package openid4vp

import (
	"crypto/ecdh"
	"fmt"
	"strings"
)

// DefaultEphemeralKeyCurve is the curve an ephemeral response-encryption key
// is generated on when a deployment names none.
//
// P-256, and deliberately not the strongest curve on offer. Unlike the
// credential-encryption key, whose curve follows the recipient's own key,
// this one is the verifier's choice and the wallet has to encrypt to it.
// OpenID4VP names no mandatory-to-implement curve for ECDH-ES, so the only
// curve a wallet can be assumed to do is the one every deployed wallet
// already does. A deployment that knows its wallets names a larger one.
const DefaultEphemeralKeyCurve = "P-256"

// SupportedEphemeralKeyCurves are the curves an ephemeral
// response-encryption key may be generated on, written as the JWK `crv`
// names an operator puts in the configuration.
//
// The three NIST curves, which are the ones jwx will both import as an ECDH
// key and publish in a JWK. X25519 is a valid ECDH-ES curve and is
// deliberately absent: it is a different key type (OKP, not EC), so
// admitting it is more than widening this list.
var SupportedEphemeralKeyCurves = []string{"P-256", "P-384", "P-521"}

// EphemeralKeyCurve resolves a JWK `crv` name to the curve to generate on.
//
// An empty name gives the default rather than an error: the configuration
// section may be absent entirely, which is the one case a struct-tag
// default cannot reach, and a deployment that said nothing has asked for
// the default.
//
// Any other unrecognised name is refused rather than quietly replaced. A
// deployment that wrote "secp384r1", or "P-384 " with a stray space, and
// silently got P-256 would advertise - and decrypt under - a curve it did
// not choose, and would have no way to tell from the outside.
func EphemeralKeyCurve(name string) (ecdh.Curve, error) {
	switch name {
	case "", DefaultEphemeralKeyCurve:
		return ecdh.P256(), nil
	case "P-384":
		return ecdh.P384(), nil
	case "P-521":
		return ecdh.P521(), nil
	default:
		return nil, fmt.Errorf(
			"ephemeral encryption key curve %q is not supported; use one of %s",
			name, strings.Join(SupportedEphemeralKeyCurves, ", "))
	}
}
