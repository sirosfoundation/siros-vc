package jose

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"sort"

	"github.com/golang-jwt/jwt/v5"
)

// RFC 9964 gives ML-DSA one JWK key type, AKP ("Algorithm Key Pair"),
// whose `alg` member names the parameter set. Unlike EC, the key type
// alone does not say how large the key is, so `alg` is REQUIRED and is
// what every size below is taken from.
const (
	KeyTypeAKP = "AKP"

	AlgMLDSA44 = "ML-DSA-44"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

// mldsaParameters maps each AKP algorithm to its FIPS 204 parameter
// set. Built lazily through a function rather than a package-level map
// because mldsa.Parameters is returned by a call, and the package
// documents those calls as the way to compare them.
func mldsaParameters(alg string) (mldsa.Parameters, bool) {
	switch alg {
	case AlgMLDSA44:
		return mldsa.MLDSA44(), true
	case AlgMLDSA65:
		return mldsa.MLDSA65(), true
	case AlgMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// MLDSAAlgorithm names the AKP algorithm a public key belongs to.
func MLDSAAlgorithm(key *mldsa.PublicKey) (string, error) {
	if key == nil {
		return "", fmt.Errorf("no ML-DSA key")
	}
	switch params := key.Parameters(); params {
	case mldsa.MLDSA44():
		return AlgMLDSA44, nil
	case mldsa.MLDSA65():
		return AlgMLDSA65, nil
	case mldsa.MLDSA87():
		return AlgMLDSA87, nil
	default:
		return "", fmt.Errorf("no AKP algorithm names the parameter set %s", params)
	}
}

// ParseAKPJWK reads an RFC 9964 AKP public key.
//
// The key's SIZE IS CHECKED AGAINST ITS OWN `alg`: mldsa.NewPublicKey
// takes the parameter set and the encoding separately and refuses an
// encoding of the wrong length, so a key claiming ML-DSA-87 while
// carrying ML-DSA-44 bytes is refused here rather than at verification.
func ParseAKPJWK(jwk map[string]any) (*mldsa.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	if kty != KeyTypeAKP {
		return nil, fmt.Errorf("invalid key type, expected %s, got %v", KeyTypeAKP, jwk["kty"])
	}

	alg, ok := jwk["alg"].(string)
	if !ok || alg == "" {
		return nil, fmt.Errorf("an AKP key must carry `alg`, which is what names its parameter set")
	}
	params, ok := mldsaParameters(alg)
	if !ok {
		return nil, fmt.Errorf("no ML-DSA parameter set is named %q; this understands %s, %s and %s",
			alg, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87)
	}

	encoded, ok := jwk["pub"].(string)
	if !ok || encoded == "" {
		return nil, fmt.Errorf("missing `pub` in AKP key")
	}
	// RFC 9964 Section 2: `pub` is base64url without padding.
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decoding `pub`: %w", err)
	}

	key, err := mldsa.NewPublicKey(params, raw)
	if err != nil {
		return nil, fmt.Errorf("reading a %s public key: %w", alg, err)
	}
	return key, nil
}

// AKPJWK renders an ML-DSA public key as an RFC 9964 AKP JWK.
func AKPJWK(key *mldsa.PublicKey) (map[string]any, error) {
	alg, err := MLDSAAlgorithm(key)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"kty": KeyTypeAKP,
		"alg": alg,
		"pub": base64.RawURLEncoding.EncodeToString(key.Bytes()),
	}, nil
}

// AKPThumbprintMembers are the REQUIRED members of an AKP key, in the
// lexicographic order RFC 7638 Section 3.3 hashes them in. RFC 9964
// Section 2.3 fixes them as alg, kty and pub - `alg`, which for most
// key types is optional and excluded from the thumbprint, is part of
// this one, because it is what distinguishes the parameter sets.
var AKPThumbprintMembers = []string{"alg", "kty", "pub"}

func init() {
	// Register the ML-DSA methods so a JWT naming one of them parses.
	// golang-jwt ships no post-quantum method, and without this a
	// parser that was told ML-DSA is acceptable still fails at
	// "signing method (ML-DSA-44) is unavailable".
	for _, alg := range []string{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87} {
		method := &SigningMethodMLDSA{alg: alg}
		jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return method })
	}
}

// SigningMethodMLDSA signs and verifies with ML-DSA (FIPS 204), the
// JOSE binding for which is RFC 9964.
//
// It expects a *mldsa.PrivateKey to sign and a *mldsa.PublicKey to
// verify, and REFUSES A KEY WHOSE PARAMETER SET IS NOT THE ONE ITS
// `alg` NAMES: ML-DSA-44 and ML-DSA-87 are different algorithms, and a
// header that names one while the key is the other is the same
// mismatch a polymorphic identifier invites.
type SigningMethodMLDSA struct {
	alg string
}

func (m *SigningMethodMLDSA) Alg() string { return m.alg }

func (m *SigningMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: %s verification needs an *mldsa.PublicKey, got %T",
			jwt.ErrInvalidKeyType, m.alg, key)
	}
	alg, err := MLDSAAlgorithm(pub)
	if err != nil {
		return err
	}
	if alg != m.alg {
		return fmt.Errorf("%w: this token says %s and its key is %s", jwt.ErrInvalidKeyType, m.alg, alg)
	}
	// RFC 9964 Section 3.1: the JWS signing input is signed directly,
	// with an empty ML-DSA context.
	if err := mldsa.Verify(pub, []byte(signingString), sig, &mldsa.Options{}); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

func (m *SigningMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: %s signing needs a crypto.Signer, got %T",
			jwt.ErrInvalidKeyType, m.alg, key)
	}
	pub, ok := signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s signing needs an ML-DSA key, got %T",
			jwt.ErrInvalidKeyType, m.alg, signer.Public())
	}
	alg, err := MLDSAAlgorithm(pub)
	if err != nil {
		return nil, err
	}
	if alg != m.alg {
		return nil, fmt.Errorf("%w: asked for %s with an %s key", jwt.ErrInvalidKeyType, m.alg, alg)
	}
	return signer.Sign(nil, []byte(signingString), &mldsa.Options{})
}

// MLDSASigningMethod returns the method for an AKP algorithm.
func MLDSASigningMethod(alg string) (*SigningMethodMLDSA, error) {
	if _, ok := mldsaParameters(alg); !ok {
		return nil, fmt.Errorf("no ML-DSA parameter set is named %q", alg)
	}
	return &SigningMethodMLDSA{alg: alg}, nil
}

// MLDSAAlgorithms lists the AKP algorithms, sorted, for a parser's
// list of acceptable methods.
func MLDSAAlgorithms() []string {
	algs := []string{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}
	sort.Strings(algs)
	return algs
}
