package apiv1

import (
	"strings"
	"testing"

	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/internal/verifier/db"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// offeredCircuit is what the configuration below offers, and what every
// session opened under it must record.
const offeredCircuit = "urn:circuits:longfellow:nym_auth:v1"

// withZkpReqOffer configures a verifier that offers one circuit.
func withZkpReqOffer(t *testing.T, client *Client) {
	t.Helper()
	client.cfg.Verifier.PreferredVPFormats = &openid4vp.VPFormatsSupported{
		ZkpReq: &openid4vp.ZkpReqFormat{SystemIDValues: []string{offeredCircuit}},
	}
}

// A session records the zkp_req offer its request object carries, on every
// path that opens one.
//
// Through the real handlers and the real store, because the recording is
// the point: circuitZkRequestFor prefers a session's own offer and falls
// back to the configuration when there is none, so a path that never
// records one silently keeps the behaviour this change exists to replace -
// and every unit test of circuitZkRequestFor still passes.
func TestASessionRecordsTheZkpReqOfferItWasOpenedWith(t *testing.T) {
	t.Run("the OIDC relying-party flow", func(t *testing.T) {
		ctx := t.Context()

		client, mockDB := CreateTestClientWithMock(t, nil)
		client.cfg.Verifier.PublicURL = "https://verifier.example.com"
		withZkpReqOffer(t, client)
		client.AddPresentationTemplateForTesting(createSimplePresentationTemplate(t, []string{"openid", "profile"}))

		require.NoError(t, mockDB.Clients.Create(ctx, &db.Client{
			ClientID:      "test-client",
			RedirectURIs:  []string{"https://example.com/callback"},
			ResponseTypes: []string{"code"},
			AllowedScopes: []string{"openid", "profile"},
		}))

		resp, err := client.Authorize(ctx, &AuthorizeRequest{
			ResponseType:        "code",
			ClientID:            "test-client",
			RedirectURI:         "https://example.com/callback",
			Scope:               strings.Join([]string{"openid", "profile"}, " "),
			State:               "state",
			Nonce:               "nonce",
			CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
			CodeChallengeMethod: "S256",
		})
		require.NoError(t, err)

		session, err := client.cacheService.AuthContext.GetByID(ctx, resp.SessionID)
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, []string{offeredCircuit}, session.OfferedZkpReqSystemIDs)
	})

	t.Run("the standalone verification flow", func(t *testing.T) {
		ctx := t.Context()

		client, _ := CreateTestClientWithMock(t, nil)
		client.cfg.Verifier.PublicURL = "https://verifier.example.com"
		withZkpReqOffer(t, client)

		reply, err := client.UIInteraction(ctx, &UIInteractionRequest{DCQLQuery: createTestDCQLForVP(t)})
		require.NoError(t, err)
		require.NotNil(t, reply)

		session, err := client.cacheService.AuthContext.GetByID(ctx, reply.SessionID)
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, []string{offeredCircuit}, session.OfferedZkpReqSystemIDs)
	})
}

// A verifier that offers no zkp_req records an EMPTY offer, not an absent
// one, and that session then offers nothing rather than falling back.
//
// Absent is reserved for a session opened before the field existed. A
// node with no zkp_req configured used to record absent too, so the two
// were the same bytes on a stored context: another replica, configured
// since with a system, read that session back as pre-migration, fell back
// to its own configuration and would verify a presentation against a
// system this session never offered - which is the single thing the
// recorded offer exists to prevent.
func TestASessionWithNoZkpReqOfferRecordsAnEmptyOffer(t *testing.T) {
	ctx := t.Context()

	client, _ := CreateTestClientWithMock(t, nil)
	client.cfg.Verifier.PublicURL = "https://verifier.example.com"
	client.cfg.Verifier.PreferredVPFormats = &openid4vp.VPFormatsSupported{}

	reply, err := client.UIInteraction(ctx, &UIInteractionRequest{DCQLQuery: createTestDCQLForVP(t)})
	require.NoError(t, err)

	session, err := client.cacheService.AuthContext.GetByID(ctx, reply.SessionID)
	require.NoError(t, err)
	require.NotNil(t, session)
	require.NotNil(t, session.OfferedZkpReqSystemIDs, "a session opened now must record its offer, even an empty one")
	assert.Empty(t, session.OfferedZkpReqSystemIDs)

	// And it offers nothing, whatever this replica is configured with
	// by the time the response arrives.
	var _ *model.Cfg = client.cfg
	withZkpReqOffer(t, client)
	request := client.circuitZkRequestFor(session, openid4vp.CredentialQuery{ID: "q"})
	assert.Empty(t, request.OfferedSystemIDs,
		"a session that offered nothing must keep offering nothing")
}

// Only a session from before the field existed falls back to the
// configuration, which is the behaviour it had when it was opened.
func TestAPreMigrationSessionFallsBackToTheConfiguration(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)
	withZkpReqOffer(t, client)

	preMigration := &cache.AuthorizationContext{} // no offer recorded at all
	require.Nil(t, preMigration.OfferedZkpReqSystemIDs)

	request := client.circuitZkRequestFor(preMigration, openid4vp.CredentialQuery{ID: "q"})
	assert.Equal(t, []string{offeredCircuit}, request.OfferedSystemIDs)
}

// proof_system_values is the offer's second filter, and a response has to
// satisfy both.
//
// Only system_id_values was ever carried into verification, so an offer
// of `proof_system_values: []` - which permits no proof system at all -
// accepted any proof whose system id was listed. Absent and empty are
// opposite instructions here as everywhere else in this offer: absent
// filters nothing, empty permits nothing.
func TestTheOfferedProofSystemsNarrowTheOfferedSystemIDs(t *testing.T) {
	both := []string{nymauth.SystemLongfellowNymAuth, nymauth.SystemVegaNymAuth}

	for name, tc := range map[string]struct {
		proofSystems []string
		want         []string
	}{
		"absent names no filter, so every offered circuit stands": {
			proofSystems: nil,
			want:         both,
		},
		"empty permits no proof system, so nothing is offered": {
			proofSystems: []string{},
			want:         []string{},
		},
		"one proof system leaves the circuits that belong to it": {
			proofSystems: []string{nymauth.ProofSystemVega},
			want:         []string{nymauth.SystemVegaNymAuth},
		},
		"both proof systems leave both circuits": {
			proofSystems: []string{nymauth.ProofSystemLongfellow, nymauth.ProofSystemVega},
			want:         both,
		},
		"a proof system no offered circuit belongs to leaves nothing": {
			proofSystems: []string{"some-other-system-v1"},
			want:         []string{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := CreateTestClientWithMock(t, nil)
			session := &cache.AuthorizationContext{
				OfferedZkpReqSystemIDs:    both,
				OfferedZkpReqProofSystems: tc.proofSystems,
			}

			request := client.circuitZkRequestFor(session, openid4vp.CredentialQuery{ID: "q"})
			assert.Equal(t, tc.want, request.OfferedSystemIDs)
		})
	}
}

// Both halves of the offer are recorded, so the intersection a response
// is checked against is the one the request object advertised.
func TestASessionRecordsBothHalvesOfTheZkpReqOffer(t *testing.T) {
	ctx := t.Context()

	client, _ := CreateTestClientWithMock(t, nil)
	client.cfg.Verifier.PublicURL = "https://verifier.example.com"
	client.cfg.Verifier.PreferredVPFormats = &openid4vp.VPFormatsSupported{
		ZkpReq: &openid4vp.ZkpReqFormat{
			SystemIDValues:    []string{nymauth.SystemLongfellowNymAuth, nymauth.SystemVegaNymAuth},
			ProofSystemValues: []string{nymauth.ProofSystemVega},
		},
	}

	reply, err := client.UIInteraction(ctx, &UIInteractionRequest{DCQLQuery: createTestDCQLForVP(t)})
	require.NoError(t, err)

	session, err := client.cacheService.AuthContext.GetByID(ctx, reply.SessionID)
	require.NoError(t, err)
	require.NotNil(t, session)
	assert.Equal(t, []string{nymauth.SystemLongfellowNymAuth, nymauth.SystemVegaNymAuth}, session.OfferedZkpReqSystemIDs)
	assert.Equal(t, []string{nymauth.ProofSystemVega}, session.OfferedZkpReqProofSystems)

	// Which is what verification is then held to: Longfellow was
	// advertised as a circuit but its proof system was not.
	request := client.circuitZkRequestFor(session, openid4vp.CredentialQuery{ID: "q"})
	assert.Equal(t, []string{nymauth.SystemVegaNymAuth}, request.OfferedSystemIDs)
}
