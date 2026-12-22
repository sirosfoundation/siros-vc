package openid4vci

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// foreignCurve is a curve this package will not agree over. P-224 is used
// rather than a made-up one because it is a real NIST curve that
// crypto/elliptic implements and crypto/ecdh does not, so a key on it can
// actually be generated and handed to the code under test.
func foreignCurve() elliptic.Curve { return elliptic.P224() }

// TestCheckECDHCurveAcceptsExactlyTheSupportedSet pins the policy function
// against SupportedECDHCurves itself rather than against a second list, so
// adding a curve to the package cannot leave this test asserting the old
// set.
func TestCheckECDHCurveAcceptsExactlyTheSupportedSet(t *testing.T) {
	for _, c := range SupportedECDHCurves {
		assert.NoError(t, checkECDHCurve(c, "key agreement key"), "%s should be supported", c.Params().Name)
	}
	assert.Error(t, checkECDHCurve(foreignCurve(), "key agreement key"))
}

// TestCheckECDHCurveRefusesAnUnsupportedCurve covers the rejection branch
// and the message it produces. The message is asserted because it is what
// an operator who has configured an unusable key will read: it has to name
// the curve they chose and the curves they could have chosen.
func TestCheckECDHCurveRefusesAnUnsupportedCurve(t *testing.T) {
	err := checkECDHCurve(foreignCurve(), "credential encryption key 3")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential encryption key 3")
	assert.Contains(t, err.Error(), "P-224")
	for _, c := range SupportedECDHCurves {
		assert.Contains(t, err.Error(), c.Params().Name)
	}
}

// TestCheckECDHCurveRefusesNoCurveAtAll covers the nil branch. A nil curve
// is what an *ecdsa.PublicKey zero value carries, so reaching the loop with
// one would panic in Params() rather than refuse.
func TestCheckECDHCurveRefusesNoCurveAtAll(t *testing.T) {
	err := checkECDHCurve(nil, "key agreement key")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no curve")
}

// TestSupportedJWACurveMirrorsSupportedECDHCurves checks the two curve
// vocabularies agree. supportedJWACurve answers in JWK crv names and
// checkECDHCurve answers in elliptic.Curve values; the package would still
// compile if they disagreed, and a wallet would then be told its key was
// unacceptable by one and acceptable by the other.
func TestSupportedJWACurveMirrorsSupportedECDHCurves(t *testing.T) {
	for _, c := range SupportedECDHCurves {
		crv := jwa.NewEllipticCurveAlgorithm(jwaCurveName(c))
		assert.True(t, supportedJWACurve(crv), "%s should be a supported JWA curve", crv)
		assert.NoError(t, checkECDHCurve(c, "key agreement key"))
	}
	assert.False(t, supportedJWACurve(jwa.NewEllipticCurveAlgorithm("P-224")))
	assert.False(t, supportedJWACurve(jwa.NewEllipticCurveAlgorithm("Ed25519")))
}

// TestSupportedJWACurveNamesListsEveryCurve covers the error-message helper.
func TestSupportedJWACurveNamesListsEveryCurve(t *testing.T) {
	names := supportedJWACurveNames()
	for _, c := range SupportedECDHCurves {
		assert.Contains(t, names, jwaCurveName(c))
	}
}

// TestNewSoftwareKeyAgreementKeyRefusesAnUnsupportedCurve covers the
// constructor's own curve check. Without it the key would be accepted here
// and fail later inside crypto/ecdh, by which time it is advertised in the
// issuer's metadata.
func TestNewSoftwareKeyAgreementKeyRefusesAnUnsupportedCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(foreignCurve(), rand.Reader)
	require.NoError(t, err)

	agreement, err := NewSoftwareKeyAgreementKey(key)
	require.Error(t, err)
	assert.Nil(t, agreement)
	assert.Contains(t, err.Error(), "P-224")
}

// TestNewCredentialEncryptionRefusesAKeyOnAnUnsupportedCurve covers the
// same policy one layer out, for a key that arrives already built.
//
// A *ecdsa.PrivateKey on a foreign curve is caught by
// NewSoftwareKeyAgreementKey, but a KeyAgreementKey - which is how a
// PKCS#11 token's key arrives - is taken as given and never passes through
// that constructor. The check in NewCredentialEncryption is the only thing
// standing between a misconfigured token key and the published metadata.
func TestNewCredentialEncryptionRefusesAKeyOnAnUnsupportedCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(foreignCurve(), rand.Reader)
	require.NoError(t, err)

	encryption, err := NewCredentialEncryption([]crypto.PrivateKey{opaqueKeyAgreement{key: key}}, false, false)
	require.Error(t, err)
	assert.Nil(t, encryption)
	// The exact refusal is asserted, not merely that P-224 is mentioned.
	// Measured: with the curve check removed this key is still refused, by
	// jwk.Import failing to encode P-224 a few lines later - and that error
	// names the curve too, so the looser assertion passed with the check
	// gone. What is being tested is that the policy refuses the key, before
	// anything is published.
	assert.Contains(t, err.Error(), "curve P-224 is not supported")
}

// TestEphemeralPublicKeyRefusesAnUnsupportedRecipientCurve covers the
// curve check that runs before the epk is compared to the recipient key.
//
// The order matters more than the result. want is the curve of the key the
// request named, so a request naming a key on a curve this package does not
// agree over must be refused outright - not compared against the epk and
// then handed to ECDH, which for an HSM-held key means handing the token a
// point on a curve nobody validated.
func TestEphemeralPublicKeyRefusesAnUnsupportedRecipientCurve(t *testing.T) {
	ephemeral, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	epk, err := jwk.Import(ephemeral.Public())
	require.NoError(t, err)

	headers := jwe.NewHeaders()
	require.NoError(t, headers.Set(jwe.EphemeralPublicKeyKey, epk))

	pub, err := ephemeralPublicKey(headers, foreignCurve())
	require.Error(t, err)
	assert.Nil(t, pub)
	// Again the exact refusal, for the same reason. The epk here is on
	// P-256, so the "epk is on X but the key it names is on Y" comparison
	// that follows would refuse this too, and its message also names P-224.
	// Measured: with the curve check removed, an assertion that only looked
	// for "P-224" still passed.
	assert.Contains(t, err.Error(), "curve P-224 is not supported")
	assert.NotContains(t, err.Error(), "epk is on")

	// The same headers are accepted once the recipient curve is one this
	// package agrees over, so the refusal above is the curve policy and not
	// a malformed epk.
	pub, err = ephemeralPublicKey(headers, elliptic.P256())
	require.NoError(t, err)
	assert.NotNil(t, pub)
}

// responseEncryptionJWK renders a wallet's public key the way §8.3 asks for
// it: a single public JWK carrying the alg it wants the response encrypted
// under.
func responseEncryptionJWK(t *testing.T, public *ecdsa.PublicKey, alg string) json.RawMessage {
	t.Helper()
	key, err := jwk.Import(public)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AlgorithmKey, alg))
	serialized, err := json.Marshal(key)
	require.NoError(t, err)
	return serialized
}

// TestRecipientKeyAcceptsEverySupportedCurve checks that a wallet asking
// for its response on P-384 or P-521 is answered rather than refused.
//
// This is the response-side counterpart of the request-side curve support:
// the two directions are configured independently, and an issuer that
// decrypts a P-384 request but refuses to encrypt to a P-384 key would
// still fail the wallet, just one step later.
func TestRecipientKeyAcceptsEverySupportedCurve(t *testing.T) {
	for _, c := range SupportedECDHCurves {
		t.Run(c.Params().Name, func(t *testing.T) {
			wallet, err := ecdsa.GenerateKey(c, rand.Reader)
			require.NoError(t, err)

			params := &CredentialResponseEncryption{
				JWK: responseEncryptionJWK(t, &wallet.PublicKey, AlgECDHESA256KW),
			}

			key, alg, err := params.recipientKey()
			require.NoError(t, err)
			require.NotNil(t, key)
			assert.Equal(t, AlgECDHESA256KW, alg.String())

			ec, ok := key.(jwk.ECDSAPublicKey)
			require.True(t, ok)
			crv, ok := ec.Crv()
			require.True(t, ok)
			assert.Equal(t, jwaCurveName(c), crv.String())
		})
	}
}

// TestRecipientKeyRefusesAKeyItCannotEncryptTo covers the refusals that
// stand between a wallet's JWK and jwe.Encrypt. Each one exists because the
// alternative is failing after the credential has been issued.
func TestRecipientKeyRefusesAKeyItCannotEncryptTo(t *testing.T) {
	wallet, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	t.Run("absent", func(t *testing.T) {
		_, _, err := (&CredentialResponseEncryption{}).recipientKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "required")
	})

	t.Run("not a JWK", func(t *testing.T) {
		params := &CredentialResponseEncryption{JWK: json.RawMessage(`{"kty":"nonsense"}`)}
		_, _, err := params.recipientKey()
		require.Error(t, err)
	})

	t.Run("a private key", func(t *testing.T) {
		private, err := jwk.Import(wallet)
		require.NoError(t, err)
		require.NoError(t, private.Set(jwk.AlgorithmKey, AlgECDHESA256KW))
		serialized, err := json.Marshal(private)
		require.NoError(t, err)

		params := &CredentialResponseEncryption{JWK: serialized}
		_, _, err = params.recipientKey()
		require.Error(t, err)
	})

	t.Run("no alg", func(t *testing.T) {
		key, err := jwk.Import(&wallet.PublicKey)
		require.NoError(t, err)
		serialized, err := json.Marshal(key)
		require.NoError(t, err)

		params := &CredentialResponseEncryption{JWK: serialized}
		_, _, err = params.recipientKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "alg")
	})

	t.Run("an alg this issuer does not perform", func(t *testing.T) {
		params := &CredentialResponseEncryption{
			JWK: responseEncryptionJWK(t, &wallet.PublicKey, "ECDH-ES+A128KW"),
		}
		_, _, err := params.recipientKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ECDH-ES+A128KW")
	})

	// An Ed25519 key parses and validates as a JWK and carries an alg, so
	// it reaches the type assertion rather than any earlier refusal. ECDH
	// needs a key on a curve with a shared-secret operation, which OKP
	// signing keys do not have.
	t.Run("not an EC key", func(t *testing.T) {
		public, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		key, err := jwk.Import(public)
		require.NoError(t, err)
		require.NoError(t, key.Set(jwk.AlgorithmKey, AlgECDHESA256KW))
		serialized, err := json.Marshal(key)
		require.NoError(t, err)

		params := &CredentialResponseEncryption{JWK: serialized}
		_, _, err = params.recipientKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must be an EC public key")
	})

	// RFC 7517 §4.3: key_ops states what the key may be used for, so a key
	// that names operations and omits key agreement says it is not for
	// this. Refusing here rather than encrypting anyway keeps the wallet's
	// own declaration authoritative.
	t.Run("key_ops that do not permit key agreement", func(t *testing.T) {
		key, err := jwk.Import(&wallet.PublicKey)
		require.NoError(t, err)
		require.NoError(t, key.Set(jwk.AlgorithmKey, AlgECDHESA256KW))
		require.NoError(t, key.Set(jwk.KeyOpsKey, jwk.KeyOperationList{jwk.KeyOpSign, jwk.KeyOpVerify}))
		serialized, err := json.Marshal(key)
		require.NoError(t, err)

		params := &CredentialResponseEncryption{JWK: serialized}
		_, _, err = params.recipientKey()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "key_ops")
	})
}
