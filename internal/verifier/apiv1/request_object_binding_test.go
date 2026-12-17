package apiv1

import (
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/verifier/db"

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

// TestConcurrentFirstFetchesAgreeOnTheChallenge is the race, not the
// sequential refetch beside it.
//
// The challenge used to be minted on first fetch: read the empty nonce,
// generate one, write it back. Two wallets fetching one fresh session at
// the same time - a re-scanned QR, a client that prefetches - each read
// empty, each generated a different challenge, and each stored it.
// AuthContext.Update replaces the document by session id, so the later
// write won and the wallet acting on the earlier request object had its
// presentation refused on a nonce it was never given.
//
// The session comes from Authorize, never hand-built: a fixture that sets
// the nonce itself passes whether minting is eager or lazy, which is no
// test at all.
//
// The race is still not reproducible in-process - see the comment at the
// assertion - so what is pinned here is the property that removes it:
// Authorize mints the challenge, and every fetch reads it. Run with -race.
func TestConcurrentFirstFetchesAgreeOnTheChallenge(t *testing.T) {
	ctx := t.Context()
	client, mockDB := CreateTestClientWithMock(t, nil)
	client.cfg.Verifier.PublicURL = "https://verifier.example.com"
	client.AddPresentationTemplateForTesting(createSimplePresentationTemplate(t, []string{"openid", "pid"}))

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	require.NoError(t, client.SetSigningKeyForTesting(key))

	require.NoError(t, mockDB.Clients.Create(ctx, &db.Client{
		ClientID:      "test-client",
		RedirectURIs:  []string{"https://example.com/callback"},
		ResponseTypes: []string{"code"},
		AllowedScopes: []string{"openid", "pid"},
	}))

	authz, err := client.Authorize(ctx, &AuthorizeRequest{
		ResponseType:        "code",
		ClientID:            "test-client",
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid pid",
		State:               "state",
		Nonce:               "the-oidc-nonce",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
	})
	require.NoError(t, err)

	// Read before any fetch. The property that removes the race is that
	// the challenge is already there when Authorize returns - checking
	// after a fetch proves nothing, because a lazy mint would have filled
	// it in by then.
	created, err := client.cacheService.AuthContext.GetByID(ctx, authz.SessionID)
	require.NoError(t, err)
	mintedAtCreation := created.RequestObjectNonce
	require.NotEmpty(t, mintedAtCreation,
		"Authorize must mint the challenge; a session that leaves it empty lets each fetch invent one")
	require.NotEqual(t, "the-oidc-nonce", mintedAtCreation,
		"and it is not the caller's own OIDC parameter")

	const fetches = 8
	nonces := make([]string, fetches)
	errs := make([]error, fetches)
	var wg sync.WaitGroup
	for i := range fetches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.GetOIDCRequestObject(ctx, &GetRequestObjectRequest{SessionID: authz.SessionID})
			if err != nil {
				errs[i] = err
				return
			}
			claims := jwt.MapClaims{}
			if _, _, err := jwt.NewParser().ParseUnverified(resp.RequestObject, claims); err != nil {
				errs[i] = err
				return
			}
			nonces[i], _ = claims["nonce"].(string)
		}()
	}
	wg.Wait()

	for i, err := range errs {
		require.NoErrorf(t, err, "fetch %d failed", i)
	}

	// Every fetch served the challenge the session was created with.
	//
	// The interleaving itself is not reproducible in-process: the
	// in-memory store hands every reader the same object, so a
	// read-modify-write looks atomic against it. The assertion above is
	// what carries this test - a session that leaves Authorize without a
	// challenge is what made two concurrent fetches generate two.

	// Every wallet was handed the same challenge, so whichever request
	// object a holder answers, the session can check it.
	require.NotEmpty(t, nonces[0])
	for i, got := range nonces {
		require.Equalf(t, nonces[0], got, "fetch %d was served a different challenge", i)
	}

	assert.Equal(t, mintedAtCreation, nonces[0])
}
