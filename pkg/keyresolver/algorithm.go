package keyresolver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"fmt"
	"slices"

	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

// KeyAlgorithm names a FULLY-SPECIFIED signature algorithm: one whose
// name fixes the curve as well as the family, in the sense of RFC 9864.
//
// Nothing here is ever named "EdDSA", and that omission is the point.
// "EdDSA" (COSE -8) names the family and leaves the curve to a
// separate parameter, so a deployment that keys on it CANNOT TELL
// Ed25519 FROM Ed448. Such a deployment cannot retire Ed25519 without
// also refusing Ed448, and cannot admit Ed448 without also admitting
// Ed25519 - whichever it does, it does to both. The same is true of
// "ES256" if it were read as "ECDSA on whatever curve the key holds".
//
// Deprecating one algorithm is therefore only enforceable if the
// accepted set names curves, which is why these constants do.
type KeyAlgorithm string

// The algorithms this package can name. Each fixes a curve.
const (
	AlgEd25519 KeyAlgorithm = "Ed25519" // RFC 9864, COSE -19
	AlgEd448   KeyAlgorithm = "Ed448"   // RFC 9864, COSE -53
	AlgES256   KeyAlgorithm = "ES256"   // ECDSA on P-256
	AlgES384   KeyAlgorithm = "ES384"   // ECDSA on P-384
	AlgES512   KeyAlgorithm = "ES512"   // ECDSA on P-521
)

// AlgorithmOf names the fully-specified algorithm that key signs with.
//
// It reports an error rather than a guess for a key it cannot name,
// including an ECDSA key on a curve outside the three above: a caller
// comparing the result against an accepted set must not be handed a
// name that set might happen to contain.
func AlgorithmOf(key crypto.PublicKey) (KeyAlgorithm, error) {
	switch k := key.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", fmt.Errorf("an Ed25519 public key is %d bytes, not %d", ed25519.PublicKeySize, len(k))
		}
		return AlgEd25519, nil
	case ed448.PublicKey:
		if k.IsZero() {
			return "", fmt.Errorf("the Ed448 public key is not initialised")
		}
		return AlgEd448, nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "", fmt.Errorf("the ECDSA public key names no curve")
		}
		switch k.Curve {
		case elliptic.P256():
			return AlgES256, nil
		case elliptic.P384():
			return AlgES384, nil
		case elliptic.P521():
			return AlgES512, nil
		default:
			return "", fmt.Errorf("no fully-specified algorithm is defined here for ECDSA on %s", k.Curve.Params().Name)
		}
	case nil:
		return "", fmt.Errorf("no public key")
	default:
		return "", fmt.Errorf("no fully-specified algorithm is defined here for a %T public key", key)
	}
}

// CheckAccepted returns nil only if key's algorithm is one of accept.
//
// IT FAILS CLOSED, AND AN EMPTY accept ACCEPTS NOTHING. That is what
// keeps this generalisation from widening anything: a caller gets a
// key of a type it did not ask for only by naming that type, so
// adding an algorithm here admits it at no call site until a call
// site says so, and removing one from a call site's list is a
// deprecation that actually bites.
func CheckAccepted(key crypto.PublicKey, accept []KeyAlgorithm) error {
	if len(accept) == 0 {
		return fmt.Errorf("no algorithms are accepted here, so no key can be: name the ones this caller verifies with")
	}
	alg, err := AlgorithmOf(key)
	if err != nil {
		return fmt.Errorf("the resolved key cannot be checked against the accepted algorithms, so it is refused: %w", err)
	}
	if !slices.Contains(accept, alg) {
		return fmt.Errorf("the resolved key signs %s, and this caller accepts only %s", alg, joinAlgorithms(accept))
	}
	return nil
}

// joinAlgorithms renders a set for an error message.
func joinAlgorithms(algs []KeyAlgorithm) string {
	out := make([]string, len(algs))
	for i, a := range algs {
		out[i] = string(a)
	}
	return fmt.Sprintf("%v", out)
}
