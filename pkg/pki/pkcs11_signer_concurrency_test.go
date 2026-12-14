//go:build pkcs11

package pki_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/pki"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One PKCS#11 session carries ONE operation at a time: C_SignInit starts
// it and C_Sign finishes it. A PKCS11Signer holds a single session for
// its whole life, so two goroutines interleaving those four calls get
// CKR_OPERATION_ACTIVE at best - and at worst one signature made under
// the other's mechanism.
//
// Nothing in the type's signature says a caller must serialise, and two
// unrelated components handed the same signer could not coordinate if it
// did. PKCS11ECDH in this package already serialises its own session;
// this is the signer catching up.
//
// Measured against a real token rather than asserted about the source,
// because what is being checked is what the module does when the
// sequence is broken.
func TestPKCS11Signer_ConcurrentSignsDoNotCollide(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	hsm := setupLocalSoftHSM2(t)
	useSoftHSMConf(t, hsm)
	hsm.generateKeyPair(t, "EC", "concurrent-signer")

	signer, err := pki.NewPKCS11Signer(&pki.PKCS11Config{
		ModulePath: hsm.modulePath,
		SlotID:     hsm.slotID,
		PIN:        hsm.userPIN,
		KeyLabel:   "concurrent-signer",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = signer.Close() })

	public, ok := signer.PublicKey().(*ecdsa.PublicKey)
	require.True(t, ok, "an EC key must present an *ecdsa.PublicKey")

	const goroutines = 8
	const perGoroutine = 10

	var wg sync.WaitGroup
	errs := make(chan error, goroutines*perGoroutine)

	for g := range goroutines {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range perGoroutine {
				// A different message per signature, so a signature
				// that verifies cannot be one made for someone else's
				// data and returned to the wrong caller.
				data := fmt.Appendf(nil, "goroutine %d, signature %d", g, i)
				sig, err := signer.Sign(t.Context(), data)
				if err != nil {
					errs <- fmt.Errorf("goroutine %d, signature %d: %w", g, i, err)
					continue
				}
				digest := sha256.Sum256(data)
				half := len(sig) / 2
				r := new(big.Int).SetBytes(sig[:half])
				s := new(big.Int).SetBytes(sig[half:])
				if !ecdsa.Verify(public, digest[:], r, s) {
					errs <- fmt.Errorf("goroutine %d, signature %d does not verify for its own message", g, i)
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)

	var failures []error
	for err := range errs {
		failures = append(failures, err)
	}
	assert.Emptyf(t, failures, "%d of %d concurrent signatures failed; one session carries one operation at a time: %v",
		len(failures), goroutines*perGoroutine, failures)
}

// Close must not pull the session out from under a signature that is
// still inside the module.
//
// A caller can abandon a Sign that is still running: a context deadline
// returns to the caller while the goroutine stays in the C call. If
// Close then ran unsynchronised it would CloseSession, release the
// module and nil the context while C_Sign was executing against them -
// at best a failure in an unrelated component, at worst a call into an
// unloaded library.
//
// Three things are asserted, and two of them hold whatever the
// scheduler does:
//
//   - Signatures really were being made, so the run cannot pass by
//     refusing all of them and never touching the teardown at all.
//   - No signature SUCCEEDS once Close has returned. A call that began
//     after that must be refused; one that succeeded would mean Close
//     left a usable session behind, or returned while another was
//     still using it.
//   - Close itself does not fail, and a second Close does not either -
//     releasing the module twice would take it from another user of
//     the same library.
//
// Whether a signature is inside the module at the instant Close runs is
// the one part no external test can guarantee. RSA keeps each
// C_Sign in the token for long enough, and every goroutine has
// completed one signature before Close is called, that the gap between
// iterations is a few nanoseconds of Go against milliseconds of
// locked work, across eight goroutines. It fires: with the
// synchronisation removed, this test does not fail, it dies with
// SIGSEGV inside the unloaded module.
func TestPKCS11Signer_CloseWaitsForAnActiveSignature(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	hsm := setupLocalSoftHSM2(t)
	useSoftHSMConf(t, hsm)
	// RSA rather than EC: the point is to spend as long as possible
	// inside the token with the lock held, so Close has something to
	// wait for.
	hsm.generateKeyPair(t, "RSA", "teardown-signer")

	signer, err := pki.NewPKCS11Signer(&pki.PKCS11Config{
		ModulePath: hsm.modulePath,
		SlotID:     hsm.slotID,
		PIN:        hsm.userPIN,
		KeyLabel:   "teardown-signer",
	})
	require.NoError(t, err)

	// closed is set the instant Close returns. A goroutine reads it
	// BEFORE each call, so "it was already closed when this one began"
	// is a fact about ordering and not about when the read happened.
	var closed atomic.Bool
	var succeeded, succeededAfterClose atomic.Int64

	const signers = 8
	ready := make(chan struct{}, signers)
	var wg sync.WaitGroup

	for range signers {
		wg.Add(1)
		go func() {
			defer wg.Done()

			// Ready means "this goroutine has completed a signature",
			// not "this goroutine has been scheduled". Signalling
			// before the first call is what let Close run against a
			// signer nobody was using yet.
			first, err := signer.Sign(t.Context(), []byte("warm up"))
			if err == nil && len(first) > 0 {
				succeeded.Add(1)
			}
			ready <- struct{}{}

			for range 200 {
				wasClosed := closed.Load()
				sig, err := signer.Sign(t.Context(), []byte("teardown"))
				if err != nil {
					// A refusal is the correct answer once the signer
					// is closed, and the only other answer allowed.
					continue
				}
				assert.NotEmpty(t, sig)
				succeeded.Add(1)
				if wasClosed {
					succeededAfterClose.Add(1)
				}
			}
		}()
	}
	for range signers {
		<-ready
	}

	assert.NoError(t, signer.Close())
	closed.Store(true)
	wg.Wait()

	assert.Positive(t, succeeded.Load(),
		"no signature succeeded, so this run never reached the teardown it is meant to race")
	assert.Zero(t, succeededAfterClose.Load(),
		"a signature succeeded although Close had already returned before it began; the session outlived the teardown")

	// And a fresh call afterwards is refused rather than reaching for a
	// module that is no longer loaded.
	_, err = signer.Sign(t.Context(), []byte("after close"))
	assert.Error(t, err, "signing after Close must be refused, not attempted")

	// Idempotent: releasing the module twice would take it away from
	// another user of the same library.
	assert.NoError(t, signer.Close())
}
