package apiv1

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oidcSession is the session an OIDC-initiated flow leaves behind: the
// relying party's client_id and the OIDC nonce in ClientID and Nonce, and
// what the request object advertised stored separately.
func oidcSession() *cache.AuthorizationContext {
	return &cache.AuthorizationContext{
		ClientID:              "my-rp",
		Nonce:                 "the-oidc-nonce",
		RequestObjectClientID: "x509_hash:abc123",
		RequestObjectNonce:    "the-request-object-challenge",
	}
}

// TestRequestObjectBindingUsesTheAdvertisedValues is the defect in #120.
//
// The OIDC path stores the relying party's client_id and the caller's own
// nonce parameter in the session, and advertises different values to the
// wallet. Binding against the session's first pair refused every correct
// wallet with "audience mismatch: expected my-rp, got x509_hash:...".
func TestRequestObjectBindingUsesTheAdvertisedValues(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	clientID, nonce, err := client.requestObjectBinding(oidcSession())
	require.NoError(t, err)

	assert.Equal(t, "x509_hash:abc123", clientID)
	assert.Equal(t, "the-request-object-challenge", nonce)
	assert.NotEqual(t, "my-rp", clientID, "the RP's client_id is not what the wallet was given")
	assert.NotEqual(t, "the-oidc-nonce", nonce, "the OIDC nonce is not what the wallet was given")
}

// TestRequestObjectBindingDoesNotFallBackToTheCallerSuppliedNonce is the
// replay this must not permit.
//
// The OIDC nonce parameter is supplied by whoever starts the session. If
// an unfetched request object fell back to it, a caller could open a
// session quoting the nonce from a presentation it captured, never fetch
// the request object, and replay that presentation against its own
// session - the audience matches, because it is the same verifier.
//
// So a session with no request-object challenge is refused, not bound to
// something the caller chose.
func TestRequestObjectBindingDoesNotFallBackToTheCallerSuppliedNonce(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	captured := oidcSession()
	captured.Nonce = "a-nonce-lifted-from-a-captured-presentation"
	captured.RequestObjectNonce = "" // the request object was never fetched

	_, nonce, err := client.requestObjectBinding(captured)
	require.Error(t, err)
	assert.Empty(t, nonce)
	assert.NotEqual(t, "a-nonce-lifted-from-a-captured-presentation", nonce)
	assert.Contains(t, err.Error(), "challenge")
}

// TestRequestObjectBindingRefusesASessionThatAdvertisedNothing. An empty
// expected value is not "no opinion": the validator skips the audience
// and nonce checks when it is given one, so returning an empty value
// would drop the check rather than refuse the session.
func TestRequestObjectBindingRefusesASessionThatAdvertisedNothing(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	noClientID := oidcSession()
	noClientID.RequestObjectClientID = ""
	_, _, err := client.requestObjectBinding(noClientID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "client id")

	_, _, err = client.requestObjectBinding(nil)
	require.Error(t, err)
}

// TestRequestObjectBindingDoesNotRecomputeTheClientID covers the rotation
// case: what the wallet was told is a fact about this session, so a
// certificate change between request and response - or a response
// reaching a replica part way through a rollout - must not move the value
// a correct presentation is checked against.
func TestRequestObjectBindingDoesNotRecomputeTheClientID(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	live, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	session := oidcSession()
	session.RequestObjectClientID = "x509_hash:the-certificate-that-was-live-then"
	require.NotEqual(t, live, session.RequestObjectClientID)

	clientID, _, err := client.requestObjectBinding(session)
	require.NoError(t, err)
	assert.Equal(t, session.RequestObjectClientID, clientID,
		"the binding follows what this session advertised, not the certificate loaded now")
}

// TestCreateRequestObjectRefusesAnIdentifierItCannotSignAs is the
// consistency x509_hash needs.
//
// Under that scheme the Client Identifier IS a hash of the signing
// certificate, and the wallet checks it by hashing the x5c leaf. A
// request object advertising the identifier a session was published with,
// signed by a certificate that rotated under it, is refused by every
// conforming wallet - for a reason only the wallet can see.
//
// So it is refused here, naming the cause. The session is lost either
// way; what changes is whether anyone can tell why.
func TestCreateRequestObjectRefusesAnIdentifierItCannotSignAs(t *testing.T) {
	client := newSigningTestClient(t)

	signableAs, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	const publishedAs = "x509_hash:the-certificate-that-was-live-then"
	require.NotEqual(t, signableAs, publishedAs)

	_, err = client.CreateRequestObject(t.Context(), "a-session", createTestDCQLForVP(t), "a-nonce", publishedAs, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), publishedAs, "the refusal names what the session was published as")
	assert.Contains(t, err.Error(), signableAs, "and what this instance can sign as")
	assert.Contains(t, err.Error(), "certificate changed")
}

// TestCreateRequestObjectAdvertisesWhatItSignsAs: the agreeing case still
// produces a request object, and it carries that identifier.
func TestCreateRequestObjectAdvertisesWhatItSignsAs(t *testing.T) {
	client := newSigningTestClient(t)

	signableAs, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	signed, err := client.CreateRequestObject(t.Context(), "a-session", createTestDCQLForVP(t), "a-nonce", signableAs, nil)
	require.NoError(t, err)

	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(signed, claims)
	require.NoError(t, err)
	assert.Equal(t, signableAs, claims["client_id"])
}

// TestCreateRequestObjectRefusesWithoutAnIdentifier fails closed: a
// request object with an empty client_id asks the wallet to address its
// presentation to nobody.
func TestCreateRequestObjectRefusesWithoutAnIdentifier(t *testing.T) {
	client := newSigningTestClient(t)

	_, err := client.CreateRequestObject(t.Context(), "a-session", createTestDCQLForVP(t), "a-nonce", "", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "client id")
}

// TestQRCodeReadsTheIdentifierFromTheSession covers the agreement a
// wallet actually checks.
//
// The wallet reads client_id from the QR, fetches the request_uri beside
// it, and compares that client_id against the request object's. Both
// used to derive their own from whichever certificate served them, so a
// rotation between the scan and the fetch could publish two different
// identifiers for one session.
//
// The response is a PNG, so this asserts on which sessions can produce
// one rather than on the payload: a session carrying a published
// identifier does, and one carrying none does not. Deriving its own, as
// before, would serve both.
func TestQRCodeReadsTheIdentifierFromTheSession(t *testing.T) {
	ctx := t.Context()
	client, _ := CreateTestClientWithMock(t, nil)

	newSession := func(t *testing.T, id, publishedAs string) {
		t.Helper()
		require.NoError(t, client.cacheService.AuthContext.Create(ctx, &cache.AuthorizationContext{
			SessionID:             id,
			Status:                cache.SessionStatusPending,
			CreatedAt:             time.Now(),
			ExpiresAt:             time.Now().Add(10 * time.Minute).Unix(),
			RequestObjectClientID: publishedAs,
		}))
	}

	t.Run("published with an identifier", func(t *testing.T) {
		newSession(t, "qr-has-identifier", "x509_hash:what-this-session-was-published-as")
		resp, err := client.GetQRCode(ctx, &GetQRCodeRequest{SessionID: "qr-has-identifier"})
		require.NoError(t, err)
		require.NotEmpty(t, resp.ImageData)
	})

	// Inventing one here is the divergence this exists to prevent: the
	// request object would then be free to invent a different one.
	t.Run("published with none", func(t *testing.T) {
		newSession(t, "qr-no-identifier", "")
		_, err := client.GetQRCode(ctx, &GetQRCodeRequest{SessionID: "qr-no-identifier"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "client id")
	})
}

// TestGetOIDCRequestObjectRefusesASessionThatAdvertisedNothing is the
// legacy-session path.
//
// A session created before the identifier was stored has no record of
// what it was published as. An earlier revision settled that on first
// fetch, which raced: two instances could each pick their own
// certificate's identifier and each write it, and the store replaces by
// session id, so the later write moved the binding under a request the
// earlier one had already served. Refused instead - such a session lives
// at most one presentation timeout.
func TestGetOIDCRequestObjectRefusesASessionThatAdvertisedNothing(t *testing.T) {
	ctx := t.Context()
	client, _ := CreateTestClientWithMock(t, nil)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	require.NoError(t, client.SetSigningKeyForTesting(key))

	require.NoError(t, client.cacheService.AuthContext.Create(ctx, &cache.AuthorizationContext{
		SessionID:          "legacy-session",
		Status:             cache.SessionStatusPending,
		CreatedAt:          time.Now(),
		ExpiresAt:          time.Now().Add(10 * time.Minute).Unix(),
		RequestObjectNonce: "a-challenge",
		DCQLQuery:          createTestDCQLForVP(t),
		// RequestObjectClientID absent: this session predates it.
	}))

	_, err = client.GetOIDCRequestObject(ctx, &GetRequestObjectRequest{SessionID: "legacy-session"})
	require.Error(t, err)
}
