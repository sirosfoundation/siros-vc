package openid4vci

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requestEncryption builds an issuer with one key and returns it with its
// published JWK set.
func requestEncryption(t *testing.T) (*CredentialEncryption, jwk.Set) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	e, err := NewCredentialEncryption([]crypto.PrivateKey{private}, false, false)
	require.NoError(t, err)
	require.True(t, e.Enabled())
	set, err := jwk.Parse(e.RequestMetadata().JWKS)
	require.NoError(t, err)
	return e, set
}

// publishedKeyFor returns the published JWK that names alg.
func publishedKeyFor(t *testing.T, set jwk.Set, alg string) jwk.Key {
	t.Helper()
	for i := range set.Len() {
		k, ok := set.Key(i)
		require.True(t, ok)
		if a, ok := k.Algorithm(); ok && a.String() == alg {
			return k
		}
	}
	t.Fatalf("no published key for alg %q", alg)
	return nil
}

// TestARequestEncryptedWithEitherAlgorithmIsDecrypted is the point of
// publishing both: a wallet that performs only direct ECDH-ES must be able
// to encrypt a Credential Request to this issuer.
//
// That is not a convenience. §8.2 requires an encrypted request whenever
// credential_response_encryption is present, so with response encryption
// required a wallet that cannot encrypt a request cannot be issued to at
// all - and the response-side offer of ECDH-ES would be unreachable.
func TestARequestEncryptedWithEitherAlgorithmIsDecrypted(t *testing.T) {
	payload := []byte(`{"credential_configuration_id":"pid"}`)

	for _, alg := range RequestEncryptionAlgValuesSupported {
		for _, enc := range RequestEncryptionEncValuesSupported {
			t.Run(alg+"/"+enc, func(t *testing.T) {
				e, set := requestEncryption(t)
				published := publishedKeyFor(t, set, alg)

				encrypted, err := jwe.Encrypt(payload,
					jwe.WithKey(jwa.NewKeyEncryptionAlgorithm(alg), published),
					jwe.WithContentEncryption(jwa.NewContentEncryptionAlgorithm(enc)))
				require.NoError(t, err)

				got, err := e.DecryptRequest(encrypted)
				require.NoError(t, err)
				assert.Equal(t, payload, got)
			})
		}
	}
}

// TestEveryPublishedKeyNamesAnAlgorithmThisIssuerDecrypts ties the metadata
// to the decrypter. §10 requires the JWE alg to equal the chosen JWK's alg,
// so a published entry naming an algorithm DecryptRequest refuses would be
// an invitation to an error.
func TestEveryPublishedKeyNamesAnAlgorithmThisIssuerDecrypts(t *testing.T) {
	_, set := requestEncryption(t)

	seen := map[string]string{} // alg -> kid
	for i := range set.Len() {
		k, ok := set.Key(i)
		require.True(t, ok)
		alg, ok := k.Algorithm()
		require.True(t, ok, "every published key must carry an alg")
		assert.Contains(t, RequestEncryptionAlgValuesSupported, alg.String())
		kid, ok := k.KeyID()
		require.True(t, ok)
		seen[alg.String()] = kid
	}

	for _, alg := range RequestEncryptionAlgValuesSupported {
		assert.Contains(t, seen, alg, "every accepted algorithm must be published")
	}
	// One key, so one kid: the thumbprint covers kty/crv/x/y and not alg.
	kids := map[string]bool{}
	for _, kid := range seen {
		kids[kid] = true
	}
	assert.Len(t, kids, 1, "the entries describe one key, so they share its kid")
}

// TestADirectAgreementCarryingAWrappedKeyIsRefused covers RFC 7518 §4.6.1:
// under direct agreement the JWE Encrypted Key must be absent. A value
// there means the sender wrapped a key the direct branch would ignore,
// which is a disagreement about which key encrypts the content.
func TestADirectAgreementCarryingAWrappedKeyIsRefused(t *testing.T) {
	e, set := requestEncryption(t)
	published := publishedKeyFor(t, set, AlgECDHES)

	encrypted, err := jwe.Encrypt([]byte(`{"x":1}`),
		jwe.WithKey(jwa.ECDH_ES(), published),
		jwe.WithContentEncryption(jwa.A256GCM()))
	require.NoError(t, err)

	// The second segment is empty for direct agreement; put something there.
	segments := strings.Split(string(encrypted), ".")
	require.Len(t, segments, 5)
	require.Empty(t, segments[1], "direct agreement encrypts no key")
	segments[1] = base64.RawURLEncoding.EncodeToString([]byte("not-an-empty-key"))

	_, err = e.DecryptRequest([]byte(strings.Join(segments, ".")))
	require.Error(t, err)
}

// TestATamperedWrappedKeyIsRefused covers the other half of that rule: the
// key-wrap branch must not hand a forged key through to AES-GCM.
//
// RFC 3394 key unwrap authenticates as well as decrypts, so a wrapped key
// that was altered in transit - or one wrapped under a KEK derived from a
// different Z - fails at the unwrap rather than yielding a wrong content
// encryption key that the decryption would then fail on obscurely. The
// refusal is the same either way, which is the point: nothing about which
// step objected reaches the wallet.
func TestATamperedWrappedKeyIsRefused(t *testing.T) {
	e, set := requestEncryption(t)
	published := publishedKeyFor(t, set, AlgECDHESA256KW)

	encrypted, err := jwe.Encrypt([]byte(`{"x":1}`),
		jwe.WithKey(jwa.ECDH_ES_A256KW(), published),
		jwe.WithContentEncryption(jwa.A256GCM()))
	require.NoError(t, err)

	segments := strings.Split(string(encrypted), ".")
	require.Len(t, segments, 5)
	require.NotEmpty(t, segments[1], "the key wrap encrypts a key")

	wrapped, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)
	wrapped[0] ^= 0xFF
	segments[1] = base64.RawURLEncoding.EncodeToString(wrapped)

	_, err = e.DecryptRequest([]byte(strings.Join(segments, ".")))
	require.Error(t, err)
}

// TestARequestUnderAnAlgorithmThisIssuerDoesNotPerformIsRefused checks that
// accepting a second algorithm did not turn the gate into "any ECDH-ES
// variant".
func TestARequestUnderAnAlgorithmThisIssuerDoesNotPerformIsRefused(t *testing.T) {
	e, set := requestEncryption(t)
	published := publishedKeyFor(t, set, AlgECDHESA256KW)

	// Re-label the key so jwx will encrypt under the unsupported variant.
	clone, err := published.Clone()
	require.NoError(t, err)
	require.NoError(t, clone.Set(jwk.AlgorithmKey, "ECDH-ES+A128KW"))

	encrypted, err := jwe.Encrypt([]byte(`{"x":1}`),
		jwe.WithKey(jwa.ECDH_ES_A128KW(), clone),
		jwe.WithContentEncryption(jwa.A256GCM()))
	require.NoError(t, err)

	_, err = e.DecryptRequest(encrypted)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported request encryption alg")
}

// TestAWalletWithOnlyDirectAgreementCompletesBothHalves is the end-to-end
// shape the interoperability goal is about: such a wallet encrypts its
// request, and gets a response encrypted to its own key, with neither half
// using a key wrap.
func TestAWalletWithOnlyDirectAgreementCompletesBothHalves(t *testing.T) {
	e, set := requestEncryption(t)
	published := publishedKeyFor(t, set, AlgECDHES)

	request := []byte(`{"credential_configuration_id":"pid"}`)
	encrypted, err := jwe.Encrypt(request,
		jwe.WithKey(jwa.ECDH_ES(), published),
		jwe.WithContentEncryption(jwa.A256GCM()))
	require.NoError(t, err)

	decrypted, err := e.DecryptRequest(encrypted)
	require.NoError(t, err)
	require.Equal(t, request, decrypted)

	wallet, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	params := &CredentialResponseEncryption{
		JWK: responseEncryptionJWK(t, &wallet.PublicKey, AlgECDHES),
		Enc: EncA256GCM,
	}
	require.NoError(t, params.Validate())

	reply, err := e.EncryptResponse(params, []byte(`{"credentials":[{"credential":"a.b.c"}]}`))
	require.NoError(t, err)

	opened, err := jwe.Decrypt([]byte(reply), jwe.WithKey(jwa.ECDH_ES(), wallet))
	require.NoError(t, err)

	var body map[string]any
	require.NoError(t, json.Unmarshal(opened, &body))
	assert.Contains(t, body, "credentials")
}

// TestDirectKeyAgreementIsAcceptedForTheRequest pins the interoperability
// decision itself, which the tests above cannot: they loop over
// RequestEncryptionAlgValuesSupported, so removing an entry removes the
// case rather than failing it. The assertion that would catch that has to
// name the algorithm.
//
// §8.2 makes this the load-bearing half: an encrypted request is required
// whenever credential_response_encryption is present, so dropping ECDH-ES
// here puts this issuer out of reach of a wallet that performs no key
// wrap, whatever the response metadata offers.
func TestDirectKeyAgreementIsAcceptedForTheRequest(t *testing.T) {
	assert.Contains(t, RequestEncryptionAlgValuesSupported, AlgECDHES)
	assert.Contains(t, RequestEncryptionAlgValuesSupported, AlgECDHESA256KW)
}

// TestTheRequestAcceptsEveryContentEncryptionTheResponseOffers closes the
// same gap one layer down. §8.2 makes an encrypted request the only route
// to response encryption, so a content encryption algorithm offered for
// the response and refused for the request is offered to nobody: a wallet
// that performs only that algorithm cannot encrypt the request that would
// carry the offer.
func TestTheRequestAcceptsEveryContentEncryptionTheResponseOffers(t *testing.T) {
	for _, enc := range ResponseEncryptionEncValuesSupported {
		assert.Contains(t, RequestEncryptionEncValuesSupported, enc,
			"a response-only content encryption algorithm cannot be reached")
	}
}

// TestAnAgreedKeyIsTheLengthItsHeaderNames pins the refusal that keeps a
// derived or unwrapped key honest: A128GCM takes a 16-byte key and A256GCM
// a 32-byte one, and accepting the wrong length means decrypting under a
// weaker cipher than the header claims.
func TestAnAgreedKeyIsTheLengthItsHeaderNames(t *testing.T) {
	for _, tc := range []struct {
		enc  string
		want int
	}{{EncA256GCM, 32}, {EncA128GCM, 16}} {
		got, ok := contentEncryptionKeySize(tc.enc)
		require.True(t, ok, "%s is offered, so its key length must be known", tc.enc)
		assert.Equal(t, tc.want, got)
	}
	_, ok := contentEncryptionKeySize("A192GCM")
	assert.False(t, ok, "an algorithm this issuer does not perform has no length here")
}
