//go:build pkcs11

package pki_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"sync"
	"testing"

	"github.com/SUNET/vc/pkg/pki"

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
