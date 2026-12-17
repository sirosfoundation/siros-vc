package apiv1

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRequestObjectBindingUsesTheAdvertisedClientID is the defect in #120.
//
// The OIDC path stores the relying party's client_id in the session and
// sends VerifierClientID to the wallet. Binding against the session's copy
// refused every correct wallet with
// "audience mismatch: expected my-rp, got x509_san_dns:...".
func TestRequestObjectBindingUsesTheAdvertisedClientID(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	advertised, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)
	require.NotEmpty(t, advertised)

	clientID, _, err := client.requestObjectBinding(&cache.AuthorizationContext{
		ClientID:           "my-rp",
		Nonce:              "oidc-nonce",
		RequestObjectNonce: "request-object-challenge",
	})
	require.NoError(t, err)

	assert.Equal(t, advertised, clientID,
		"the presentation binds to what the request object advertised")
	assert.NotEqual(t, "my-rp", clientID,
		"the relying party's client_id is not what the wallet was given")
}

// TestRequestObjectBindingPrefersTheRequestObjectNonce: the OIDC nonce and
// the request object's challenge are different values with different jobs,
// and only the second one reached the wallet.
func TestRequestObjectBindingPrefersTheRequestObjectNonce(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	_, nonce, err := client.requestObjectBinding(&cache.AuthorizationContext{
		ClientID:           "my-rp",
		Nonce:              "oidc-nonce",
		RequestObjectNonce: "request-object-challenge",
	})
	require.NoError(t, err)

	assert.Equal(t, "request-object-challenge", nonce)
}

// TestRequestObjectBindingFallsBackForSessionsWithoutAnOIDCNonce covers the
// OpenID4VP and UI paths, which mint the request object's challenge as the
// session's Nonce and have no separate OIDC nonce to keep apart from it.
// Reading RequestObjectNonce alone would leave those sessions with an empty
// expected nonce, which the validator treats as "do not check".
func TestRequestObjectBindingFallsBackForSessionsWithoutAnOIDCNonce(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	_, nonce, err := client.requestObjectBinding(&cache.AuthorizationContext{
		ClientID: "x509_san_dns:verifier.example.com",
		Nonce:    "the-only-nonce",
	})
	require.NoError(t, err)

	assert.Equal(t, "the-only-nonce", nonce)
}

// TestRequestObjectBindingRefusesASessionWithNoChallenge fails closed. An
// empty expected nonce is not "no opinion": VPTokenValidator skips the
// nonce check entirely when it is empty, so returning one would drop the
// freshness check instead of refusing the session.
func TestRequestObjectBindingRefusesASessionWithNoChallenge(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	_, _, err := client.requestObjectBinding(&cache.AuthorizationContext{ClientID: "my-rp"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "challenge")
}

// TestRequestObjectBindingRefusesNoSession keeps the nil case from reading
// as a session with nothing configured.
func TestRequestObjectBindingRefusesNoSession(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)

	_, _, err := client.requestObjectBinding(nil)
	require.Error(t, err)
}
