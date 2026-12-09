// Package ed448 provides Ed448 signing for Go, which the standard
// library does not implement, behind the types and the JOSE/COSE
// vocabulary the rest of go-cryptoutil uses.
//
// It is a nested module so that the root module stays free of
// third-party dependencies: only a consumer that actually needs Ed448
// takes on github.com/cloudflare/circl.
//
// # Only pure Ed448, only an empty context
//
// RFC 8032 Section 5.2 defines two variants, Ed448 and Ed448ph, and
// both take a context string. They are DIFFERENT ALGORITHMS producing
// different signatures over the same message, and RFC 8037 binds JOSE
// to pure Ed448 with an empty context.
//
// This package therefore exposes neither a variant nor a context
// parameter. A caller cannot select Ed448ph or set a context, so a
// signature made here is the one a JOSE or COSE verifier expects, and
// there is no second valid signature over the same message.
package ed448

import (
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"

	circl "github.com/cloudflare/circl/sign/ed448"
)

// Sizes in bytes, from RFC 8032 Section 5.2.
const (
	PublicKeySize  = circl.PublicKeySize  // 57
	PrivateKeySize = circl.PrivateKeySize // 114
	SignatureSize  = circl.SignatureSize  // 114
	SeedSize       = circl.SeedSize       // 57
)

// JOSE and COSE identifiers.
//
// ALG AND COSEAlg ARE THE FULLY-SPECIFIED ONES, registered by RFC 9864
// Section 4.1.1 and Section 4.2.1. Prefer them.
//
// EdDSA and COSEAlgEdDSA are the older polymorphic identifiers, which
// name the EdDSA family without saying which curve: RFC 8037 pairs
// them with a `crv` member, so the identifier alone does not say what
// was signed. RFC 9864 exists to replace exactly that, and a
// deployment that keys on the polymorphic name cannot tell an Ed448
// signature from an Ed25519 one - which means it cannot deprecate one
// of them without also refusing the other.
const (
	Alg     = "Ed448"
	COSEAlg = -53

	EdDSA        = "EdDSA"
	COSEAlgEdDSA = -8
	COSECurveID  = 7 // COSE Elliptic Curves: Ed448
	JWKKeyType   = "OKP"
	JWKCurveName = "Ed448"
)

// PublicKey is an Ed448 public key. It is a distinct type rather than
// a bare []byte so that a slice of the wrong length cannot be passed
// off as a key by assignment; NewPublicKey is the only way to make a
// non-empty one from bytes.
type PublicKey struct {
	key circl.PublicKey
}

// PrivateKey is an Ed448 private key.
type PrivateKey struct {
	key circl.PrivateKey
}

// NewPublicKey validates and wraps a raw Ed448 public key.
func NewPublicKey(raw []byte) (PublicKey, error) {
	if len(raw) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("an Ed448 public key is %d bytes, and this one is %d", PublicKeySize, len(raw))
	}
	return PublicKey{key: circl.PublicKey(append([]byte(nil), raw...))}, nil
}

// NewPrivateKeyFromSeed derives a private key from a 57-byte seed.
func NewPrivateKeyFromSeed(seed []byte) (PrivateKey, error) {
	if len(seed) != SeedSize {
		return PrivateKey{}, fmt.Errorf("an Ed448 seed is %d bytes, and this one is %d", SeedSize, len(seed))
	}
	return PrivateKey{key: circl.NewKeyFromSeed(seed)}, nil
}

// GenerateKey makes a new Ed448 key pair.
func GenerateKey(rand io.Reader) (PublicKey, PrivateKey, error) {
	pub, priv, err := circl.GenerateKey(rand)
	if err != nil {
		return PublicKey{}, PrivateKey{}, fmt.Errorf("generating an Ed448 key: %w", err)
	}
	return PublicKey{key: pub}, PrivateKey{key: priv}, nil
}

// Bytes returns the raw public key.
func (k PublicKey) Bytes() []byte { return append([]byte(nil), k.key...) }

// IsZero reports whether the key was never initialised. A zero
// PublicKey verifies nothing: Verify refuses it rather than treating
// it as a key that simply fails.
func (k PublicKey) IsZero() bool { return len(k.key) != PublicKeySize }

// Equal reports whether two public keys are the same, in constant time.
func (k PublicKey) Equal(other crypto.PublicKey) bool {
	o, ok := other.(PublicKey)
	if !ok || k.IsZero() || o.IsZero() {
		return false
	}
	return subtle.ConstantTimeCompare(k.key, o.key) == 1
}

// Public returns the public half, satisfying crypto.Signer.
func (k PrivateKey) Public() crypto.PublicKey {
	if len(k.key) != PrivateKeySize {
		return PublicKey{}
	}
	return PublicKey{key: k.key.Public().(circl.PublicKey)}
}

// Seed returns the private key's seed, or nil for an uninitialised
// key. The guard is not decoration: circl's Seed slices the key to 57
// bytes, which PANICS on the zero value.
func (k PrivateKey) Seed() []byte {
	if k.IsZero() {
		return nil
	}
	return append([]byte(nil), k.key.Seed()...)
}

// IsZero reports whether the key was never initialised.
func (k PrivateKey) IsZero() bool { return len(k.key) != PrivateKeySize }

// Sign signs message with pure Ed448 and an empty context.
//
// It satisfies crypto.Signer. The rand argument is ignored, as EdDSA
// signing is deterministic (RFC 8032 Section 5.2.6).
//
// opts IS REFUSED UNLESS IT IS nil OR crypto.Hash(0), and the type is
// checked, not only the hash. Testing opts.HashFunc() alone is not
// enough: circl's SignerOptions reports crypto.Hash(0) for Ed448ph
// and for a non-empty context as well, so a caller asking for either
// would have been handed a pure, empty-context signature instead -
// silently answering a different request, which is the one thing this
// package exists to make impossible.
func (k PrivateKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.IsZero() {
		return nil, fmt.Errorf("the Ed448 private key is not initialised")
	}
	switch o := opts.(type) {
	case nil:
	case crypto.Hash:
		if o != crypto.Hash(0) {
			return nil, fmt.Errorf("Ed448 signs the message itself; %s names a prehash, which is Ed448ph and a different algorithm", o)
		}
	default:
		return nil, fmt.Errorf("this signs pure Ed448 with an empty context, and %T asks for something else; pass nil or crypto.Hash(0)", opts)
	}
	return circl.Sign(k.key, message, ""), nil
}

// Verify checks a pure Ed448 signature made over message with an
// empty context.
//
// It returns an error rather than a bool so that a caller cannot
// ignore the result by writing the check without one, and so a
// malformed key or signature is distinguishable from a signature that
// simply does not verify.
func Verify(pub PublicKey, message, signature []byte) error {
	if pub.IsZero() {
		return fmt.Errorf("an Ed448 public key is %d bytes, and this one is %d", PublicKeySize, len(pub.key))
	}
	if len(signature) != SignatureSize {
		return fmt.Errorf("an Ed448 signature is %d bytes, and this one is %d", SignatureSize, len(signature))
	}
	if !circl.Verify(pub.key, message, signature, "") {
		return fmt.Errorf("Ed448 signature verification failed")
	}
	return nil
}

// JWK renders the public key as an RFC 8037 OKP JWK.
func (k PublicKey) JWK() (map[string]any, error) {
	if k.IsZero() {
		return nil, fmt.Errorf("the Ed448 public key is not initialised")
	}
	return map[string]any{
		"kty": JWKKeyType,
		"crv": JWKCurveName,
		"x":   base64.RawURLEncoding.EncodeToString(k.key),
	}, nil
}

// ParseJWK reads an RFC 8037 OKP JWK carrying an Ed448 public key.
//
// `crv` MUST say Ed448. OKP also carries Ed25519, X25519 and X448, and
// the key material of several of them is a bare byte string, so
// without this check a key for one algorithm would be read as a key
// for another.
func ParseJWK(jwk map[string]any) (PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	if kty != JWKKeyType {
		return PublicKey{}, fmt.Errorf("invalid key type, expected %s, got %v", JWKKeyType, jwk["kty"])
	}
	crv, _ := jwk["crv"].(string)
	if crv != JWKCurveName {
		return PublicKey{}, fmt.Errorf("invalid curve, expected %s, got %v", JWKCurveName, jwk["crv"])
	}
	x, _ := jwk["x"].(string)
	if x == "" {
		return PublicKey{}, fmt.Errorf("missing x in OKP key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil {
		return PublicKey{}, fmt.Errorf("decoding x: %w", err)
	}
	return NewPublicKey(raw)
}
