package apiv1

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/claimpath"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	nymv2 "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"
	"github.com/stretchr/testify/require"
)

// Observe the real request and channel dispatch without a native library.
// The tagged tests independently exercise actual wallet proofs.
type v2Probe func(nymv2.Request, []byte) nymv2.Result

func (p v2Probe) Verify(_ context.Context, req nymv2.Request, token []byte) (nymv2.Result, error) {
	return p(req, token), nil
}

func TestV2RequestDispatchAndOIDCMapping(t *testing.T) {
	ctx := t.Context()
	c, _ := CreateTestClientWithMock(t, nil)
	cfg := c.cfg.Verifier
	cfg.NymAuth.V2 = &model.NymAuthV2{}
	cfg.Inbound.OpenID4VP = &model.OpenID4VPConfig{ResponseMode: openid4vp.ResponseModeDirectPostJWT}
	cfg.PreferredVPFormats = &openid4vp.VPFormatsSupported{ZkpReq: &openid4vp.ZkpReqFormat{
		SystemIDValues: []string{nymv2.ItemAge}, ProofBackendValues: []string{nymv2.ItemBackend},
	}}
	query := openid4vp.CredentialQuery{Format: openid4vp.FormatZkpReq, ID: "age",
		Meta: openid4vp.MetaQuery{DoctypeValue: "eu.europa.ec.eudi.pid.1", SourceFormat: openid4vp.SourceFormatMsoMdoc},
		Req:  []openid4vp.ReqItem{{FnID: openid4vp.FunctionAgeCheck, Params: map[string]any{"range": "16+"}}},
	}
	rp := &cache.AuthorizationContext{
		SessionID: "reader", ClientID: "rp", Nonce: "oidc-nonce", RequestObjectNonce: "issued-wallet-challenge",
		Scopes: []string{"proof"}, ScopeQueryIDs: map[string]string{"proof": "age"},
		DCQLQuery:              &openid4vp.DCQL{Credentials: []openid4vp.CredentialQuery{query}},
		OfferedZkpReqSystemIDs: c.offeredZkpReqSystemIDs(), OfferedZkpReqProofSystems: c.offeredZkpReqProofSystems(),
	}
	template := createSimplePresentationTemplate(t, rp.Scopes)
	template.DCQLQuery = rp.DCQLQuery
	template.ClaimMappings = openid4vp.QueryMappings(map[string][]openid4vp.ClaimMapping{
		"age": {{Path: claimpath.Keys("age_check"), Claim: "old_enough"}},
	})
	c.AddPresentationTemplateForTesting(template)
	_, _, err := c.ephemeralEncryptionKey(ctx, rp.SessionID)
	require.NoError(t, err)
	var response openid4vp.VPResponse
	wire, err := cbor.Marshal(map[string]string{"system_id": nymv2.ItemAge})
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(`{"state":"reader","vp_token":{"age":["`+base64.RawURLEncoding.EncodeToString(wire)+`"]}}`), &response))
	var transcript []byte
	probe := v2Probe(func(req nymv2.Request, token []byte) nymv2.Result {
		require.Equal(t, wire, token)
		require.Equal(t, "x509_san_dns:verifier.example.com", req.VerifierID)
		require.NotContains(t, string(req.Query), "return")
		require.Equal(t, transcript, req.Transcript)
		return nymv2.Result{System: nymv2.ItemAge, ProofTime: time.Now(), Satisfied: []string{"age_check"}, ReqSet: new(0)}
	})
	c.zkBackends = map[string]circuitZkBackend{nymv2.ItemAge: {FormatZkpReq, verifier.NewLongfellowV2(probe, "", time.Minute, 5*time.Minute, c.authorizeDocumentSigner)}}
	_, err = c.zkOIDCSession(rp, false)
	require.Error(t, err)
	wallet, err := c.zkOIDCSession(rp, true)
	require.NoError(t, err)
	require.Equal(t, "rp", rp.ClientID)
	require.Equal(t, "oidc-nonce", rp.Nonce)
	require.Equal(t, rp.RequestObjectNonce, wallet.Nonce)
	require.Equal(t, cfg.PublicURL+"/verification/oidc-direct_post", wallet.ZkResponseURI)
	thumb, err := c.readerKeyThumbprint(ctx, wallet, "proof")
	require.NoError(t, err)
	wallet.ZkDCAPIOrigin = cfg.PublicURL
	for _, dc := range []bool{false, true} {
		transcript, err = circuitZkTranscripts[circuitZkChannelFor(dc)](cfg.PublicURL, wallet.ClientID, wallet.Nonce, wallet.ZkResponseURI, thumb)
		require.NoError(t, err)
		credentials, formats, _, err := c.verifyPresentedScopes(ctx, wallet, response, dc)
		require.NoError(t, err)
		require.Equal(t, FormatZkpReq, formats["proof"])
		require.Equal(t, 0, credentials["proof"][0].Credential["req_set"])
		claims, err := c.mapVerifiedOIDCClaims(rp, credentials, formats)
		require.NoError(t, err)
		require.Equal(t, map[string]any{"old_enough": true}, claims)
	}
	doubled := query
	doubled.Req = append(doubled.Req, query.Req...)
	_, _, err = c.verifyCircuitZkScope(ctx, wallet, response, "proof", doubled, false, wallet.ZkResponseURI)
	require.Error(t, err)
	wallet.ResponseMode = openid4vp.ResponseModeDirectPost
	_, _, _, err = c.verifyPresentedScopes(ctx, wallet, response, false)
	require.Error(t, err)
}
