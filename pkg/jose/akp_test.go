package jose

import (
	"crypto/mldsa"
	"encoding/base64"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAKPJWKRoundTripsEachParameterSet(t *testing.T) {
	for alg, params := range map[string]mldsa.Parameters{
		AlgMLDSA44: mldsa.MLDSA44(),
		AlgMLDSA65: mldsa.MLDSA65(),
		AlgMLDSA87: mldsa.MLDSA87(),
	} {
		t.Run(alg, func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			require.NoError(t, err)

			jwk, err := AKPJWK(key.PublicKey())
			require.NoError(t, err)
			assert.Equal(t, KeyTypeAKP, jwk["kty"])
			assert.Equal(t, alg, jwk["alg"], "`alg` is what names the parameter set")

			parsed, err := ParseAKPJWK(jwk)
			require.NoError(t, err)
			assert.True(t, parsed.Equal(key.PublicKey()))
		})
	}
}

// `alg` is REQUIRED on an AKP key, because unlike EC the key type
// alone does not say how large the key is.
func TestParseAKPJWKRefusesAKeyThatNamesNoParameterSet(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())

	for name, jwk := range map[string]map[string]any{
		"no alg at all":  {"kty": "AKP", "pub": pub},
		"an empty alg":   {"kty": "AKP", "alg": "", "pub": pub},
		"an unknown alg": {"kty": "AKP", "alg": "ML-DSA-99", "pub": pub},
		"an EdDSA alg":   {"kty": "AKP", "alg": "EdDSA", "pub": pub},
		"no pub":         {"kty": "AKP", "alg": AlgMLDSA44},
		"pub not base64": {"kty": "AKP", "alg": AlgMLDSA44, "pub": "not base64url!!"},
		"the wrong kty":  {"kty": "OKP", "alg": AlgMLDSA44, "pub": pub},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := ParseAKPJWK(jwk)
			require.Error(t, err)
			assert.Nil(t, parsed)
		})
	}
}

// A key claiming one parameter set while carrying another's bytes is
// refused when it is READ, not later at verification.
func TestParseAKPJWKRefusesAnEncodingOfTheWrongSize(t *testing.T) {
	small, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	jwk := map[string]any{
		"kty": KeyTypeAKP,
		"alg": AlgMLDSA87,
		"pub": base64.RawURLEncoding.EncodeToString(small.PublicKey().Bytes()),
	}

	parsed, err := ParseAKPJWK(jwk)

	require.Error(t, err, "ML-DSA-44 bytes must not pass as an ML-DSA-87 key")
	assert.Nil(t, parsed)
	assert.ErrorContains(t, err, AlgMLDSA87)
}

// golang-jwt ships no post-quantum method, so without the init()
// registration a parser told ML-DSA is acceptable still fails with
// "signing method is unavailable".
func TestMLDSAMethodsAreRegisteredWithTheJWTLibrary(t *testing.T) {
	for _, alg := range MLDSAAlgorithms() {
		method := jwt.GetSigningMethod(alg)
		require.NotNil(t, method, "%s must be registered", alg)
		assert.Equal(t, alg, method.Alg())
	}
}

func TestMLDSATokensRoundTrip(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	method, err := MLDSASigningMethod(AlgMLDSA65)
	require.NoError(t, err)

	signed, err := jwt.NewWithClaims(method, jwt.MapClaims{"sub": "holder"}).SignedString(key)
	require.NoError(t, err)

	parsed, err := jwt.NewParser(jwt.WithValidMethods([]string{AlgMLDSA65})).
		Parse(signed, func(*jwt.Token) (any, error) { return key.PublicKey(), nil })

	require.NoError(t, err)
	assert.True(t, parsed.Valid)
}

// ML-DSA-44 and ML-DSA-87 are DIFFERENT ALGORITHMS. A header naming
// one over a key that is the other is the mismatch a polymorphic
// identifier invites, and it is refused rather than verified.
func TestMLDSARefusesAKeyOfAnotherParameterSet(t *testing.T) {
	signingKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	otherKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	method44, err := MLDSASigningMethod(AlgMLDSA44)
	require.NoError(t, err)

	// The refusal must name the MISMATCH. An ML-DSA-87 key cannot
	// verify an ML-DSA-44 signature anyway, so "signature invalid"
	// would also be an error - and would send whoever reads it
	// looking for a tampered token instead of a mismatched pair.
	t.Run("verifying an ML-DSA-44 token with an ML-DSA-87 key", func(t *testing.T) {
		err := method44.Verify("header.body", make([]byte, mldsa.MLDSA44().SignatureSize()), otherKey.PublicKey())

		require.ErrorIs(t, err, jwt.ErrInvalidKeyType,
			"a mismatched parameter set is a key-type error, not a bad signature")
		assert.NotErrorIs(t, err, jwt.ErrSignatureInvalid)
		assert.ErrorContains(t, err, AlgMLDSA44)
		assert.ErrorContains(t, err, AlgMLDSA87)
	})

	t.Run("a tampered ML-DSA-44 token with its own key is a SIGNATURE error", func(t *testing.T) {
		err := method44.Verify("header.tampered", make([]byte, mldsa.MLDSA44().SignatureSize()), signingKey.PublicKey())

		require.ErrorIs(t, err, jwt.ErrSignatureInvalid,
			"the right key with a bad signature must not be reported as a key-type error")
		assert.NotErrorIs(t, err, jwt.ErrInvalidKeyType)
	})

	t.Run("signing ML-DSA-87 with an ML-DSA-44 key", func(t *testing.T) {
		method87, err := MLDSASigningMethod(AlgMLDSA87)
		require.NoError(t, err)
		_, err = jwt.NewWithClaims(method87, jwt.MapClaims{}).SignedString(signingKey)
		require.Error(t, err)
	})

	t.Run("verifying with a key that is not ML-DSA at all", func(t *testing.T) {
		err := method44.Verify("header.body", []byte("sig"), "not a key")
		require.ErrorIs(t, err, jwt.ErrInvalidKeyType)
	})
}

// RFC 9964 Section 2.3 puts `alg` in the thumbprint, which RFC 7638
// excludes for every other key type - it is what tells the parameter
// sets apart, so two keys differing only in it must not hash alike.
func TestAKPThumbprintMembersAreTheRequiredOnesInOrder(t *testing.T) {
	assert.Equal(t, []string{"alg", "kty", "pub"}, AKPThumbprintMembers)
}
