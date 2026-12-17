package apiv1

import (
	"testing"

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

// TestCreateRequestObjectUsesTheSessionsIdentifier covers the other end of
// the binding: the request object has to advertise what the session
// recorded, or the wallet addresses its presentation to one value and the
// response is checked against another.
//
// Recomputing it inside CreateRequestObject let a rollout serve a signed
// request object naming certificate B for a session that recorded
// certificate A.
func TestCreateRequestObjectUsesTheSessionsIdentifier(t *testing.T) {
	client := newSigningTestClient(t)

	live, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	const recorded = "x509_hash:what-this-session-advertised"
	require.NotEqual(t, live, recorded)

	signed, err := client.CreateRequestObject(t.Context(), "a-session", createTestDCQLForVP(t), "a-nonce", recorded, nil)
	require.NoError(t, err)

	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(signed, claims)
	require.NoError(t, err)

	assert.Equal(t, recorded, claims["client_id"],
		"the request object advertises what the session recorded, not this replica's certificate")
	assert.NotEqual(t, live, claims["client_id"])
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
