package apiv1

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// The OIDC bridge refuses a response carrying more than one
// presentation: "several would leave nothing to choose between them,
// refuse rather than pick". It counted the string map to decide.
//
// Only string-shaped presentations reach that map. An object one -
// circuit_zk is the first - keeps its bytes and lives in VPTokenRaw
// alone, so a response carrying one string token beside an object entry
// counted as exactly one, passed the refusal, and had the other dropped
// without a word. The ambiguity the check exists to refuse walked
// straight through it.
func TestOIDCRefusesAPresentationItCannotUse(t *testing.T) {
	decode := func(t *testing.T, body string) openid4vp.VPResponse {
		t.Helper()
		var response openid4vp.VPResponse
		require.NoError(t, json.Unmarshal([]byte(body), &response))
		return response
	}

	t.Run("one string token beside an object-only entry", func(t *testing.T) {
		response := decode(t, `{
		  "state": "s",
		  "vp_token": {
		    "pid": "a.b.c",
		    "nym_attestation": [{"circuit_id": "urn:c"}]
		  }
		}`)

		// The shape that made this reachable: the count the old check
		// used sees one token, and the response carries two
		// presentations.
		require.Len(t, response.VPToken, 1, "only the string one reaches the counted map")
		require.Len(t, response.VPTokenRaw, 2, "both are in the response")

		err := refuseUnusableOIDCPresentations(response)
		require.Error(t, err, "a presentation this flow would drop must be refused, not ignored")
		assert.Contains(t, err.Error(), "nym_attestation")
	})

	t.Run("an object-only response", func(t *testing.T) {
		response := decode(t, `{"state":"s","vp_token":{"nym_attestation":[{"circuit_id":"urn:c"}]}}`)
		assert.Error(t, refuseUnusableOIDCPresentations(response),
			"a response this flow cannot read at all is not an empty one")
	})

	// And the ordinary case still passes, so the refusal has not simply
	// closed the endpoint.
	t.Run("a single string presentation", func(t *testing.T) {
		response := decode(t, `{"state":"s","vp_token":{"pid":"a.b.c"}}`)
		assert.NoError(t, refuseUnusableOIDCPresentations(response))
	})
}
