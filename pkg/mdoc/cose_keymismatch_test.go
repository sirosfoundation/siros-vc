package mdoc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The algorithm comes from the credential's protected header and the
// key from its x5chain, and NOTHING EARLIER REQUIRES THEM TO AGREE.
// Asserting the type without checking turned every mismatched pair
// into a panic: one malformed credential took the process down
// instead of being refused.
func TestVerifySignatureRefusesAKeyTheAlgorithmDoesNotMatch(t *testing.T) {
	ecKey := mustEC(t, elliptic.P256())
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for name, c := range map[string]struct {
		pubKey    any
		algorithm int64
		wants     string
	}{
		"an ECDSA algorithm over an Ed25519 key": {edPub, AlgorithmES256, "ECDSA"},
		"EdDSA over an ECDSA key":                {&ecKey.PublicKey, AlgorithmEdDSA, "EdDSA"},
		"an ECDSA algorithm over an RSA key":     {struct{}{}, AlgorithmES384, "ECDSA"},
		"an ECDSA algorithm over no key at all":  {nil, AlgorithmES512, "ECDSA"},
	} {
		t.Run(name, func(t *testing.T) {
			var err error
			require.NotPanics(t, func() {
				err = verifySignature([]byte("signed data"), make([]byte, 64), c.pubKey, c.algorithm)
			}, "a mismatched pair must be refused, not panic")
			require.Error(t, err)
			assert.ErrorContains(t, err, c.wants)
		})
	}
}

// -7 is polymorphic: it names ECDSA-with-SHA-256 and not a curve, so
// only the pair says what the signature is. ISO 18013-5 pairs it with
// P-256, and reading a P-384 key's signature at P-256's coordinate
// width yields two numbers nobody signed.
func TestVerifyECDSARefusesAKeyOnTheWrongCurve(t *testing.T) {
	for name, c := range map[string]struct {
		curve     elliptic.Curve
		algorithm int64
		wants     string
	}{
		"-7 over a P-384 key":  {elliptic.P384(), AlgorithmES256, "P-384"},
		"-35 over a P-256 key": {elliptic.P256(), AlgorithmES384, "P-256"},
		"-36 over a P-256 key": {elliptic.P256(), AlgorithmES512, "P-256"},
		"-7 over a P-521 key":  {elliptic.P521(), AlgorithmES256, "P-521"},
	} {
		t.Run(name, func(t *testing.T) {
			key := mustEC(t, c.curve)

			err := verifyECDSA([]byte("signed data"), make([]byte, 132), &key.PublicKey, c.algorithm)

			require.Error(t, err)
			assert.ErrorContains(t, err, c.wants, "the error names the curve the key is actually on")
			assert.NotContains(t, err.Error(), "signature verification failed",
				"a mismatched pair is not a bad signature, and must not be reported as one")
		})
	}
}

// The matching pairs still verify nothing away: this is what keeps
// the two refusals above from being satisfied by refusing everything.
func TestVerifyECDSAAcceptsEachAlgorithmOnItsOwnCurve(t *testing.T) {
	for _, c := range []struct {
		curve     elliptic.Curve
		algorithm int64
		byteLen   int
	}{
		{elliptic.P256(), AlgorithmES256, 32},
		{elliptic.P384(), AlgorithmES384, 48},
		{elliptic.P521(), AlgorithmES512, 66},
	} {
		key := mustEC(t, c.curve)

		err := verifyECDSA([]byte("signed data"), make([]byte, c.byteLen*2), &key.PublicKey, c.algorithm)

		// A zero signature does not verify, but it gets as far as
		// verifying: the pair was accepted and the width was right.
		require.ErrorContains(t, err, "signature verification failed",
			"%s with %d must reach verification", c.curve.Params().Name, c.algorithm)
	}
}

// ed25519.PublicKey is a []byte, so the type assertion admits a slice
// of ANY length - and ed25519.Verify panics on one that is not 32
// bytes. An Ed448 key arriving as raw bytes took the process down.
func TestVerifyEdDSARefusesAKeyOfTheWrongLength(t *testing.T) {
	for _, size := range []int{0, 31, 33, 57} {
		var err error
		require.NotPanics(t, func() {
			err = verifyEdDSA([]byte("signed data"), make([]byte, 64), make(ed25519.PublicKey, size))
		}, "a %d-byte EdDSA key must be refused, not panic", size)
		require.ErrorContains(t, err, "bytes")
	}
}

func mustEC(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}
