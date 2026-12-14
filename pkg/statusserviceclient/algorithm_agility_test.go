package statusserviceclient

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sirosfoundation/siros-vc/pkg/pki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signerOn(t *testing.T, curve elliptic.Curve, method jwt.SigningMethod) pki.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return pki.NewKeyMaterialSigner(&pki.KeyMaterial{PrivateKey: key, SigningMethod: method})
}

func baseConfig(signer pki.Signer) Config {
	return Config{
		IngestionURL: "https://status.example.org",
		ASURL:        "https://as.example.org",
		IssuerID:     "https://issuer.example.org",
		Signer:       signer,
	}
}

// The default stays ES256, which is what siros-status-service accepts
// today. Widening it before the service does would only move the
// rejection from here to the first request.
func TestClientAssertionAlgorithmsDefaultToWhatTheServiceAccepts(t *testing.T) {
	_, err := New(baseConfig(signerOn(t, elliptic.P384(), jwt.SigningMethodES384)), nil)

	require.Error(t, err, "an ES384 signer must be refused while the service takes only ES256")
	assert.Contains(t, err.Error(), "ES256", "the error names what the service accepts")
	assert.Contains(t, err.Error(), "ES384", "and what this signer offers")
	assert.Contains(t, err.Error(), "ClientAssertionAlgorithms", "and the setting that widens it")
}

// The point of the change: the SERVICE's set decides, and an operator
// can widen it the moment the service accepts more, without a release
// here.
func TestWideningTheConfigAdmitsAnotherAlgorithm(t *testing.T) {
	cfg := baseConfig(signerOn(t, elliptic.P384(), jwt.SigningMethodES384))
	cfg.ClientAssertionAlgorithms = []string{"ES256", "ES384"}

	client, err := New(cfg, nil)

	require.NoError(t, err, "ES384 must be accepted once configured")
	require.NotNil(t, client)
}

// The signer declares its own algorithm and the key is what can
// actually produce it. Declaring ES256 over a P-384 key passes the
// allowlist and would then be rejected by the service.
func TestASignerIsRefusedWhenItsKeyCannotProduceItsAlgorithm(t *testing.T) {
	_, err := New(baseConfig(signerOn(t, elliptic.P384(), jwt.SigningMethodES256)), nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "P-256", "the error names the curve ES256 needs")
	assert.Contains(t, err.Error(), "ES384", "and what the key actually signs")
}

// A matching pair on a configured algorithm is accepted: this is what
// keeps the two refusals above from being satisfied by refusing
// everything.
func TestAMatchingPairOnAConfiguredAlgorithmIsAccepted(t *testing.T) {
	for _, c := range []struct {
		curve  elliptic.Curve
		method jwt.SigningMethod
		alg    string
	}{
		{elliptic.P256(), jwt.SigningMethodES256, "ES256"},
		{elliptic.P384(), jwt.SigningMethodES384, "ES384"},
		{elliptic.P521(), jwt.SigningMethodES512, "ES512"},
	} {
		cfg := baseConfig(signerOn(t, c.curve, c.method))
		cfg.ClientAssertionAlgorithms = []string{c.alg}

		client, err := New(cfg, nil)

		require.NoError(t, err, "%s on %s must be accepted when configured", c.alg, c.curve.Params().Name)
		require.NotNil(t, client)
	}
}

// The assertion's `jwk` header is no longer pinned to ECDSA, so an
// issuer reusing another key type is not refused here when the
// service would accept it. A key with no JWK form is still refused,
// rather than rendered into a header a verifier reads as something
// else.
func TestAssertionJWKRendersEachKeyTypeOrRefusesIt(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	for name, c := range map[string]struct {
		key     any
		wantKty string
	}{
		"an EC key":      {&ecKey.PublicKey, "EC"},
		"an Ed25519 key": {edPub, "OKP"},
		"an RSA key":     {&rsaKey.PublicKey, "RSA"},
		"an ML-DSA key":  {mldsaKey.PublicKey(), "AKP"},
	} {
		t.Run(name, func(t *testing.T) {
			jwk, err := assertionJWK(c.key)

			require.NoError(t, err)
			assert.Equal(t, c.wantKty, jwk["kty"])
		})
	}

	for name, key := range map[string]any{
		"nil":                nil,
		"a string":           "not a key",
		"a private key":      ecKey,
		"an EC key by value": ecdsa.PublicKey{},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			jwk, err := assertionJWK(key)
			require.Error(t, err)
			assert.Nil(t, jwk)
		})
	}
}

// A signer whose algorithm is configured but whose key has no JWK
// form must be refused at construction, not when the first assertion
// is built inside a retry loop.
func TestTheErrorNamesTheSettingThatWidensIt(t *testing.T) {
	_, err := New(baseConfig(signerOn(t, elliptic.P521(), jwt.SigningMethodES512)), nil)

	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "ClientAssertionAlgorithms"),
		"an operator must be told which setting to change, got %q", err)
}
