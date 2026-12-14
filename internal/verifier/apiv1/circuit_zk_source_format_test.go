package apiv1

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// meta.source_format is the third filter on what may answer a circuit_zk
// request, beside system_id_values and proof_system_values.
//
// It used to reach the response side for one purpose only - deciding
// whether proof_time was required - and restricted nothing else. Both
// circuits this build verifies prove over an mdoc, so a request that
// asked for source_format bbs_cd was answered by an mdoc proof as long
// as it carried a proof_time, and the verifier published a proof over an
// attestation format it had never asked for.
func TestTheRequestedSourceFormatNarrowsTheOfferedSystemIDs(t *testing.T) {
	both := []string{nymauth.SystemLongfellowNymAuth, nymauth.SystemVegaNymAuth}

	for name, tc := range map[string]struct {
		sourceFormat string
		proofSystems []string
		want         []string
	}{
		"no source format constrains no attestation, so every offered circuit stands": {
			sourceFormat: "",
			want:         both,
		},
		"the format these circuits prove over leaves them all": {
			sourceFormat: nymauth.SourceFormatMsoMdoc,
			want:         both,
		},
		"a format no circuit here proves over leaves nothing": {
			sourceFormat: openid4vp.SourceFormatBbsCd,
			want:         []string{},
		},
		"a format this build has never heard of leaves nothing": {
			sourceFormat: "some-future-attestation",
			want:         []string{},
		},
		"both filters apply together": {
			sourceFormat: nymauth.SourceFormatMsoMdoc,
			proofSystems: []string{nymauth.ProofSystemVega},
			want:         []string{nymauth.SystemVegaNymAuth},
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := CreateTestClientWithMock(t, nil)
			session := &cache.AuthorizationContext{
				OfferedZkpReqSystemIDs:    both,
				OfferedZkpReqProofSystems: tc.proofSystems,
			}

			request := client.circuitZkRequestFor(session, openid4vp.CredentialQuery{
				ID:   "q",
				Meta: openid4vp.MetaQuery{SourceFormat: tc.sourceFormat},
			})
			assert.Equal(t, tc.want, request.OfferedSystemIDs)
		})
	}
}

// And the refusal is real at the response, not only in the list: an mdoc
// proof offered against a bbs_cd request is turned away by name.
//
// Through the validator the dispatch actually calls, with a presentation
// that is otherwise entirely well formed and would verify - the only
// thing wrong with it is the attestation its circuit proves over.
func TestAnMdocProofCannotAnswerARequestForAnotherSourceFormat(t *testing.T) {
	presentation := zkpPresentationB64(t, nymauth.SystemLongfellowNymAuth,
		[][]byte{[]byte(strings.Repeat("c", 48))}, nowProofTime(),
		map[string]any{"age-1": true})
	body, err := json.Marshal(map[string]any{
		"state":    "s",
		"vp_token": map[string]any{"nym_attestation": []any{presentation}},
	})
	require.NoError(t, err)

	var response openid4vp.VPResponse
	require.NoError(t, json.Unmarshal(body, &response))
	raw, err := circuitZkRawToken(response, "nym_attestation")
	require.NoError(t, err)

	client, _ := CreateTestClientWithMock(t, nil)
	session := &cache.AuthorizationContext{
		OfferedZkpReqSystemIDs: []string{nymauth.SystemLongfellowNymAuth},
	}
	query := openid4vp.CredentialQuery{
		ID:   "nym_attestation",
		Req:  []openid4vp.ReqItem{{FnID: openid4vp.FunctionAgeCheck, Return: "age-1"}},
		Meta: openid4vp.MetaQuery{SourceFormat: nymauth.SourceFormatMsoMdoc},
	}

	// Asked for the attestation these circuits prove over, it verifies.
	_, err = openid4vp.ValidateZkpReqResponse(raw, client.circuitZkRequestFor(session, query))
	require.NoError(t, err, "an mdoc proof answers a request for an mdoc attestation")

	// Asked for another one, the same proof is refused.
	query.Meta.SourceFormat = openid4vp.SourceFormatBbsCd
	_, err = openid4vp.ValidateZkpReqResponse(raw, client.circuitZkRequestFor(session, query))
	require.Error(t, err, "a request for bbs_cd must not be answerable by an mdoc proof")
	assert.ErrorContains(t, err, "is not one this request offered")
}
