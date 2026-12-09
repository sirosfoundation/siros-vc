package keyresolver

import (
	"crypto"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/multiformats/go-multibase"
	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

const (
	// multicodecEd448Byte1 and multicodecEd448Byte2 form the Ed448
	// public key multicodec, 0x1203, varint-encoded as 0x83 0x24 -
	// the same encoding the P-256/384/521 codecs above use, since
	// they are its immediate neighbours 0x1200..0x1202.
	multicodecEd448Byte1 = 0x83
	multicodecEd448Byte2 = 0x24

	// ed448MultibaseKeyLen is 2 bytes of multicodec prefix plus the
	// 57-byte Ed448 public key.
	ed448MultibaseKeyLen = multicodecPrefixLen + ed448.PublicKeySize
)

// decodeMultikeyEd448 decodes a multikey-encoded Ed448 public key.
//
// It refuses any other multicodec rather than reinterpreting the
// bytes: an Ed25519 multikey is 34 bytes to this one's 59, and a
// decoder that took whichever it was handed would make the "Ed448"
// in a caller's accepted set meaningless.
func decodeMultikeyEd448(multikey string) (ed448.PublicKey, error) {
	var zero ed448.PublicKey
	if len(multikey) == 0 {
		return zero, fmt.Errorf("empty multikey")
	}

	_, decoded, err := multibase.Decode(multikey)
	if err != nil {
		return zero, fmt.Errorf("failed to decode multibase: %w", err)
	}

	if len(decoded) != ed448MultibaseKeyLen {
		return zero, fmt.Errorf("invalid Ed448 multikey length: expected %d, got %d", ed448MultibaseKeyLen, len(decoded))
	}

	if decoded[0] != multicodecEd448Byte1 || decoded[1] != multicodecEd448Byte2 {
		return zero, fmt.Errorf("not an Ed448 multikey: multicodec 0x%02x%02x", decoded[0], decoded[1])
	}

	return ed448.NewPublicKey(decoded[multicodecPrefixLen:])
}

// jwkToEd448 reads an OKP JWK whose crv is Ed448.
//
// The crv is REQUIRED to be Ed448. A JWK saying Ed25519 is a
// different algorithm, and "OKP with some x" is exactly the
// family-level reading this package refuses to make.
func jwkToEd448(jwk map[string]any) (ed448.PublicKey, error) {
	var zero ed448.PublicKey

	kty, _ := jwk["kty"].(string)
	if kty != "OKP" {
		return zero, fmt.Errorf("an Ed448 JWK has kty OKP, not %q", kty)
	}
	crv, _ := jwk["crv"].(string)
	if crv != "Ed448" {
		return zero, fmt.Errorf("an Ed448 JWK has crv Ed448, not %q", crv)
	}
	x, _ := jwk["x"].(string)
	if x == "" {
		return zero, fmt.Errorf("the JWK has no x")
	}
	raw, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil {
		return zero, fmt.Errorf("the JWK's x is not base64url: %w", err)
	}
	return ed448.NewPublicKey(raw)
}

// ResolveEd448 resolves an Ed448 public key from a local verification
// method, in the formats ResolveEd25519 handles.
func (l *LocalResolver) ResolveEd448(verificationMethod string) (ed448.PublicKey, error) {
	var zero ed448.PublicKey

	switch {
	case strings.HasPrefix(verificationMethod, "did:key:"):
		return decodeMultikeyEd448(strings.TrimPrefix(verificationMethod, "did:key:"))
	case strings.HasPrefix(verificationMethod, "did:jwk:"):
		jwk, err := l.parseDidJwk(verificationMethod)
		if err != nil {
			return zero, err
		}
		return jwkToEd448(jwk)
	case strings.HasPrefix(verificationMethod, "u"), strings.HasPrefix(verificationMethod, "z"):
		return decodeMultikeyEd448(verificationMethod)
	}
	return zero, fmt.Errorf("unsupported verification method format: %s", verificationMethod)
}

// ResolveAccepting resolves a key of ANY algorithm this resolver
// knows, and then refuses it unless it is one of accept.
//
// This is the generalisation of ResolveEd25519, and the accept
// argument is what makes generalising safe. ResolveEd25519 could only
// ever return an Ed25519 key, so its callers could not be handed
// another algorithm by accident; a function returning crypto.PublicKey
// loses that guarantee in the type system, so it is restored here as
// an argument the caller cannot omit. An empty accept resolves
// nothing - see CheckAccepted.
func (l *LocalResolver) ResolveAccepting(verificationMethod string, accept []KeyAlgorithm) (crypto.PublicKey, error) {
	if len(accept) == 0 {
		return nil, fmt.Errorf("no algorithms are accepted here, so no key can be: name the ones this caller verifies with")
	}

	var errs []string
	for _, alg := range accept {
		var (
			key crypto.PublicKey
			err error
		)
		switch alg {
		case AlgEd25519:
			key, err = l.ResolveEd25519(verificationMethod)
		case AlgEd448:
			key, err = l.ResolveEd448(verificationMethod)
		case AlgES256, AlgES384, AlgES512:
			key, err = l.ResolveECDSA(verificationMethod)
		default:
			return nil, fmt.Errorf("this resolver cannot resolve %s keys", alg)
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", alg, err))
			continue
		}
		// Re-check rather than trust the branch: ResolveECDSA is
		// reached for any of three accepted names and returns a key
		// on whichever curve the method actually held, which need
		// not be the one that was asked for.
		if err := CheckAccepted(key, accept); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", alg, err))
			continue
		}
		return key, nil
	}

	return nil, fmt.Errorf("no accepted key at %s (%s)", verificationMethod, strings.Join(errs, "; "))
}
