package openid4vci

import (
	"crypto"
	"crypto/ecdsa"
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

// TestAResponseIsEncryptedWithEveryOfferedPair is the whole point of
// offering more than one algorithm: a wallet that picks any advertised
// pair must get a response it can actually open.
//
// The test decrypts as the wallet does rather than asserting on the JWE
// header, because a header naming ECDH-ES proves only that jwe.Encrypt
// wrote the name down. The combinations are taken from the published
// metadata itself, so an algorithm added to the list without being
// performed fails here instead of in the field.
func TestAResponseIsEncryptedWithEveryOfferedPair(t *testing.T) {
	payload := []byte(`{"credentials":[{"credential":"a.b.c"}]}`)

	for _, alg := range ResponseEncryptionAlgValuesSupported {
		for _, enc := range ResponseEncryptionEncValuesSupported {
			t.Run(alg+"/"+enc, func(t *testing.T) {
				wallet, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)

				params := &CredentialResponseEncryption{
					JWK: responseEncryptionJWK(t, &wallet.PublicKey, alg),
					Enc: enc,
				}
				require.NoError(t, params.Validate())

				e := &CredentialEncryption{}
				serialized, err := e.EncryptResponse(params, payload)
				require.NoError(t, err)

				// The wallet's side: open it with the private half.
				decrypted, err := jwe.Decrypt([]byte(serialized),
					jwe.WithKey(jwa.NewKeyEncryptionAlgorithm(alg), wallet))
				require.NoError(t, err)
				assert.Equal(t, payload, decrypted)

				// §10: the JWE alg must equal the chosen JWK's alg.
				msg, err := jwe.Parse([]byte(serialized))
				require.NoError(t, err)
				headerAlg, ok := msg.ProtectedHeaders().Algorithm()
				require.True(t, ok)
				assert.Equal(t, alg, headerAlg.String())
			})
		}
	}
}

// TestTheOfferedAlgorithmsAreTheOnesAccepted guards the two halves that
// have to agree: what ResponseMetadata publishes and what recipientKey
// admits. A wallet reads the first and is judged by the second.
func TestTheOfferedAlgorithmsAreTheOnesAccepted(t *testing.T) {
	// ResponseMetadata is gated on an issuer key, because §8.3 ties
	// response encryption to request encryption. So build a real one.
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	e, err := NewCredentialEncryption([]crypto.PrivateKey{issuerKey}, false, false)
	require.NoError(t, err)

	published := e.ResponseMetadata()
	require.NotNil(t, published)
	assert.Equal(t, ResponseEncryptionAlgValuesSupported, published.AlgValuesSupported)
	assert.Equal(t, ResponseEncryptionEncValuesSupported, published.EncValuesSupported)

	wallet, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, alg := range published.AlgValuesSupported {
		t.Run("accepts "+alg, func(t *testing.T) {
			params := &CredentialResponseEncryption{
				JWK: responseEncryptionJWK(t, &wallet.PublicKey, alg),
				Enc: published.EncValuesSupported[0],
			}
			_, got, err := params.recipientKey()
			require.NoError(t, err)
			assert.Equal(t, alg, got.String())
		})
	}
}

// TestDirectKeyAgreementIsOfferedForTheResponse pins the interoperability
// decision this list exists to carry: HAIP §5 obliges a wallet to support
// ECDH-ES over P-256 for OpenID4VP, and nothing in OpenID4VCI or HAIP
// obliges it to support any key wrap. Dropping ECDH-ES from the response
// metadata would refuse such a wallet outright, and with
// encryption_required set that ends issuance rather than downgrading it.
func TestDirectKeyAgreementIsOfferedForTheResponse(t *testing.T) {
	assert.Contains(t, ResponseEncryptionAlgValuesSupported, AlgECDHES)
	assert.Contains(t, ResponseEncryptionAlgValuesSupported, AlgECDHESA256KW)
	assert.Contains(t, ResponseEncryptionEncValuesSupported, EncA256GCM)
	assert.Contains(t, ResponseEncryptionEncValuesSupported, EncA128GCM)
}

// TestAnAlgorithmThisIssuerDoesNotPerformIsStillRefused checks that
// widening the set did not turn it into "anything goes": the JWK's alg is
// still matched against the published list, and the refusal still names
// what was asked for.
func TestAnAlgorithmThisIssuerDoesNotPerformIsStillRefused(t *testing.T) {
	wallet, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, alg := range []string{"ECDH-ES+A128KW", "ECDH-ES+A192KW", "RSA-OAEP-256", "dir"} {
		t.Run(alg, func(t *testing.T) {
			params := &CredentialResponseEncryption{
				JWK: responseEncryptionJWK(t, &wallet.PublicKey, alg),
				Enc: EncA256GCM,
			}
			_, _, err := params.recipientKey()
			require.Error(t, err)
			assert.Contains(t, err.Error(), alg)
		})
	}

	t.Run("an enc this issuer does not perform", func(t *testing.T) {
		params := &CredentialResponseEncryption{
			JWK: responseEncryptionJWK(t, &wallet.PublicKey, AlgECDHES),
			Enc: "A192GCM",
		}
		require.Error(t, params.Validate())
	})
}

// TestTheWalletsChosenKeyIdIsEchoed covers §10's kid rule across both
// algorithms: a wallet that offered several keys has to be able to tell
// which one the response was encrypted to.
func TestTheWalletsChosenKeyIdIsEchoed(t *testing.T) {
	wallet, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, alg := range ResponseEncryptionAlgValuesSupported {
		t.Run(alg, func(t *testing.T) {
			key, err := jwk.Import(&wallet.PublicKey)
			require.NoError(t, err)
			require.NoError(t, key.Set(jwk.AlgorithmKey, alg))
			require.NoError(t, key.Set(jwk.KeyIDKey, "wallet-key-1"))
			serialized, err := json.Marshal(key)
			require.NoError(t, err)

			e := &CredentialEncryption{}
			out, err := e.EncryptResponse(&CredentialResponseEncryption{
				JWK: serialized, Enc: EncA256GCM,
			}, []byte(`{}`))
			require.NoError(t, err)

			msg, err := jwe.Parse([]byte(out))
			require.NoError(t, err)
			kid, ok := msg.ProtectedHeaders().KeyID()
			require.True(t, ok)
			assert.Equal(t, "wallet-key-1", kid)
		})
	}
}
