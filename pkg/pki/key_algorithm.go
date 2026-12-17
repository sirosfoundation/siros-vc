package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// DefaultRSASigningMethod is what an RSA key signs with when the
// deployment names no algorithm.
//
// RS256, whatever the modulus. No specification ties the hash to the key
// size: RFC 7518 section 3.3 pairs RS256/RS384/RS512 with the hash alone
// and constrains the key only to a 2048-bit minimum, so RS256 with a
// 4096-bit key is ordinary and widely deployed.
//
// This replaced a rule that read the hash off the modulus - 3072 bits meant
// RS384, 4096 meant RS512 - which had no source and failed silently: a
// deployment that grew its HSM key started naming RS512 without changing
// anything else, and every relying party configured for RS256 refused the
// result.
var DefaultRSASigningMethod = jwt.SigningMethodRS256

// DefaultRSAHash is DefaultRSASigningMethod's hash, for the callers that
// want the hash rather than the JWT method.
var DefaultRSAHash = crypto.SHA256

// signingMethodByName maps the names PKCS11Config.Algorithm accepts to
// their JWT signing methods.
var signingMethodByName = map[string]jwt.SigningMethod{
	"RS256": jwt.SigningMethodRS256,
	"RS384": jwt.SigningMethodRS384,
	"RS512": jwt.SigningMethodRS512,
	"ES256": jwt.SigningMethodES256,
	"ES384": jwt.SigningMethodES384,
	"ES512": jwt.SigningMethodES512,
}

// unsupportedAlgorithms names algorithms a deployment might reasonably ask
// for and this package cannot produce, so the refusal can say why instead
// of calling the name unknown.
//
// RSA here signs with CKM_RSA_PKCS, which is PKCS#1 v1.5 padding and
// nothing else; pkcs1v15DigestInfo refuses a PSS option outright, and
// getHashForAlgorithm has no entry for a PS name either. Accepting one
// would configure a signer that cannot sign.
var unsupportedAlgorithms = map[string]string{
	"PS256": "RSA-PSS (CKM_RSA_PKCS_PSS)",
	"PS384": "RSA-PSS (CKM_RSA_PKCS_PSS)",
	"PS512": "RSA-PSS (CKM_RSA_PKCS_PSS)",
}

// SigningMethodForKey returns the signing method for pub, honouring a
// configured algorithm name.
//
// An empty name lets the key speak: an EC key by its curve, an RSA key by
// DefaultRSASigningMethod.
//
// A name the key cannot produce is refused rather than used. A signer that
// reports an algorithm its key cannot sign makes a signature every verifier
// rejects, and the failure then appears at the relying party instead of at
// the deployment that misconfigured it.
func SigningMethodForKey(pub crypto.PublicKey, algorithm string) (jwt.SigningMethod, error) {
	natural, err := naturalSigningMethod(pub)
	if err != nil {
		return nil, err
	}
	if algorithm == "" {
		return natural, nil
	}

	if mechanism, known := unsupportedAlgorithms[algorithm]; known {
		return nil, fmt.Errorf(
			"pki: algorithm %q needs %s, which this package does not implement: it signs RSA with PKCS#1 v1.5",
			algorithm, mechanism)
	}

	method, ok := signingMethodByName[algorithm]
	if !ok {
		return nil, fmt.Errorf("pki: algorithm %q is not a supported JWS algorithm", algorithm)
	}

	switch pub.(type) {
	case *rsa.PublicKey:
		// The modulus does not name a hash, so any RS* is legitimate on
		// any RSA key. PS* would be too, if this package could produce
		// one; it is refused above.
		switch algorithm {
		case "RS256", "RS384", "RS512":
			return method, nil
		}
		return nil, fmt.Errorf("pki: algorithm %q was configured, but this is an RSA key", algorithm)
	case *ecdsa.PublicKey:
		// The curve fixes the algorithm. A configured name may confirm it,
		// never change it.
		if method.Alg() != natural.Alg() {
			return nil, fmt.Errorf("pki: algorithm %q was configured, but this key can only be %q",
				algorithm, natural.Alg())
		}
		return method, nil
	default:
		if method.Alg() != natural.Alg() {
			return nil, fmt.Errorf("pki: algorithm %q was configured, but this key can only be %q",
				algorithm, natural.Alg())
		}
		return method, nil
	}
}

// naturalSigningMethod is what the key says about itself, with no
// configuration applied.
func naturalSigningMethod(pub crypto.PublicKey) (jwt.SigningMethod, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return DefaultRSASigningMethod, nil
	case *ecdsa.PublicKey:
		if k.Curve == nil {
			return nil, fmt.Errorf("pki: an ECDSA key with no curve has no signing algorithm")
		}
		switch k.Curve.Params().Name {
		case "P-256":
			return jwt.SigningMethodES256, nil
		case "P-384":
			return jwt.SigningMethodES384, nil
		case "P-521":
			return jwt.SigningMethodES512, nil
		default:
			// An unnamed curve has no JWS algorithm. Refuse rather than
			// guess one from the bit size.
			return nil, fmt.Errorf("pki: curve %q has no JWS algorithm", k.Curve.Params().Name)
		}
	default:
		return nil, fmt.Errorf("pki: no JWS algorithm for a %T key", pub)
	}
}
