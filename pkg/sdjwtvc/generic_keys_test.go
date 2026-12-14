package sdjwtvc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/jose"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A cnf key of any type but EC used to be refused, Ed25519 included,
// so a holder bound with one could not present at all.
func TestJWKToPublicKeyReadsAnEd25519ConfirmationKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	key, err := jwkToPublicKey(map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(pub),
	})

	require.NoError(t, err)
	assert.Equal(t, ed25519.PublicKey(pub), key)
}

func TestJWKToPublicKeyReadsAnMLDSAConfirmationKey(t *testing.T) {
	signing, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	jwk, err := jose.AKPJWK(signing.PublicKey())
	require.NoError(t, err)

	key, err := jwkToPublicKey(jwk)

	require.NoError(t, err)
	require.IsType(t, &mldsa.PublicKey{}, key)
	assert.True(t, key.(*mldsa.PublicKey).Equal(signing.PublicKey()))
}

// An Ed25519 key of the wrong length is refused rather than handed to
// ed25519.Verify, which PANICS on one that is not 32 bytes.
func TestJWKToPublicKeyRefusesAMalformedOKPKey(t *testing.T) {
	for name, jwk := range map[string]map[string]any{
		"Ed448, which has no Go implementation here": {"kty": "OKP", "crv": "Ed448", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 57))},
		"an unknown curve":                           {"kty": "OKP", "crv": "X25519", "x": "AAAA"},
		"no x at all":                                {"kty": "OKP", "crv": "Ed25519"},
		"an x of the wrong length":                   {"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 57))},
	} {
		t.Run(name, func(t *testing.T) {
			var key any
			var err error
			require.NotPanics(t, func() { key, err = jwkToPublicKey(jwk) })
			require.Error(t, err)
			assert.Nil(t, key)
		})
	}
}

// ES256, ES384 and ES512 are each specified for ONE curve, so the key
// already decides which the holder can have used. Offering all three
// let a proof name an algorithm its own key cannot produce.
func TestValidMethodsForPinsECDSAToItsCurve(t *testing.T) {
	for _, c := range []struct {
		curve elliptic.Curve
		want  []string
	}{
		{elliptic.P256(), []string{"ES256"}},
		{elliptic.P384(), []string{"ES384"}},
		{elliptic.P521(), []string{"ES512"}},
	} {
		key, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		require.NoError(t, err)

		assert.Equal(t, c.want, validMethodsFor(&key.PublicKey),
			"a %s key accepts only %v", c.curve.Params().Name, c.want)
	}
}

func TestValidMethodsForPinsMLDSAToItsParameterSet(t *testing.T) {
	for alg, params := range map[string]mldsa.Parameters{
		jose.AlgMLDSA44: mldsa.MLDSA44(),
		jose.AlgMLDSA65: mldsa.MLDSA65(),
		jose.AlgMLDSA87: mldsa.MLDSA87(),
	} {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)

		assert.Equal(t, []string{alg}, validMethodsFor(key.PublicKey()))
	}
}

// Nothing is acceptable for a key this does not recognise: the
// presentation is refused rather than left to the parser.
func TestValidMethodsForRefusesAKeyItDoesNotKnow(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	assert.NotEmpty(t, validMethodsFor(&rsaKey.PublicKey), "RSA is still accepted")
	assert.Nil(t, validMethodsFor("not a key"))
	assert.Nil(t, validMethodsFor(nil))
	assert.Nil(t, validMethodsFor(&ecdsa.PublicKey{}), "an EC key on no curve names no algorithm")
}
