package openid4vp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Not every presentation is a string. A circuit_zk presentation is an
// object, and the decoder used to refuse the whole response over it.
//
// It is kept RAW and only raw: the string map is what every other
// format reads, and a re-encoded object there would hand that format a
// token it cannot parse while losing the bytes the new one needs - a
// repeated member or handle is invisible after a decode, because Go
// keeps the last of a repeated key.
func TestVPResponseKeepsObjectPresentationsRaw(t *testing.T) {
	const body = `{
	  "state": "s",
	  "vp_token": {
	    "nym_attestation": [{"circuit_id": "urn:c", "results": {"h": {"satisfied": true}}}],
	    "pid": "a.b.c"
	  }
	}`

	var response VPResponse
	require.NoError(t, json.Unmarshal([]byte(body), &response))

	assert.Equal(t, []string{"a.b.c"}, response.VPToken["pid"], "a string presentation still decodes")
	assert.NotContains(t, response.VPToken, "nym_attestation", "an object presentation is not a string token")

	raw, ok := response.VPTokenRaw["nym_attestation"]
	require.True(t, ok, "it has to be reachable as raw bytes")
	assert.Contains(t, string(raw), `"circuit_id"`)

	// Byte-for-byte what arrived, because a re-encoding is exactly
	// what a duplicate check can no longer see.
	//
	// assert.Equal and not assert.JSONEq: JSONEq decodes both sides and
	// compares the values, so it is blind to the one property this line
	// exists to pin. Re-encoded bytes, reordered members, a dropped
	// duplicate - every one of them passes a JSON comparison, and every
	// one of them is the bug.
	assert.Equal(t, `[{"circuit_id": "urn:c", "results": {"h": {"satisfied": true}}}]`, string(raw),
		"the exact bytes that arrived, spacing included")

	// Every entry, not only the object one, so a caller never has to
	// ask which map an entry is in.
	assert.Contains(t, response.VPTokenRaw, "pid")
}

// A repeated member survives in the raw bytes, which is the whole
// reason they are kept.
//
// Go keeps the LAST of a repeated key, so after a decode the first
// value is gone and nothing downstream can tell the response ever
// carried two. The duplicate check runs on these bytes; if they were
// re-encoded, or compared as JSON, both copies would already have
// collapsed into one and the check would have nothing to find.
//
// This is the case the test above could not have caught on its own: a
// JSON comparison decodes both sides, so a token that lost its
// duplicate still matches one that never had it.
func TestVPResponseKeepsARepeatedMemberInTheRawBytes(t *testing.T) {
	const body = `{
	  "state": "s",
	  "vp_token": {
	    "nym_attestation": [{"circuit_id": "urn:c", "circuit_id": "urn:evil"}]
	  }
	}`

	var response VPResponse
	require.NoError(t, json.Unmarshal([]byte(body), &response))

	raw := string(response.VPTokenRaw["nym_attestation"])
	assert.Equal(t, `[{"circuit_id": "urn:c", "circuit_id": "urn:evil"}]`, raw)
	assert.Equal(t, 2, strings.Count(raw, `"circuit_id"`),
		"both copies must still be there; after a decode only the last one is")

	// And the decode really does lose it, so the line above is not
	// asserting something that would hold either way.
	var decoded []map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &decoded))
	require.Len(t, decoded, 1)
	assert.Equal(t, "urn:evil", decoded[0]["circuit_id"],
		"Go keeps the last of a repeated key - this is what the raw bytes exist to survive")
}

// Admitting one more legitimate shape is not admitting everything.
func TestVPResponseStillRefusesAMalformedEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"a number", `{"state":"s","vp_token":{"pid": 42}}`},
		{"an array of numbers", `{"state":"s","vp_token":{"pid": [1,2]}}`},
		{"an array of arrays", `{"state":"s","vp_token":{"pid": [[]]}}`},
		{"a mixed array", `{"state":"s","vp_token":{"pid": [{"a":1}, 2]}}`},
		{"an empty array", `{"state":"s","vp_token":{"pid": []}}`},
		{"an empty string", `{"state":"s","vp_token":{"pid": ""}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var response VPResponse
			assert.Error(t, json.Unmarshal([]byte(tc.body), &response))
		})
	}
}

// A response carrying ONLY object presentations is a perfectly good
// response, and the emptiness check must not refuse it.
//
// Counting the string map here refused a circuit_zk-only response
// before anything could dispatch it - and a test whose fixture also
// carried a string presentation would never have noticed, because
// the string map was then non-empty for the wrong reason.
func TestVPResponseAcceptsAnObjectOnlyResponse(t *testing.T) {
	const body = `{
	  "state": "s",
	  "vp_token": {
	    "nym_attestation": [{"circuit_id": "urn:c"}]
	  }
	}`

	var response VPResponse
	require.NoError(t, json.Unmarshal([]byte(body), &response))

	assert.Empty(t, response.VPToken, "there are no string presentations in it")
	assert.Contains(t, response.VPTokenRaw, "nym_attestation")
	assert.NotEmpty(t, response.VPTokenEnvelope, "the whole envelope is kept, not only the entry")

	// And the envelope is the OBJECT, not one entry's array: a
	// validator handed the entry would be given an array where it
	// expects a map.
	var envelope map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(response.VPTokenEnvelope, &envelope))
	assert.Contains(t, envelope, "nym_attestation")
}

// A response that presented nothing is still refused, however it is
// spelled.
func TestVPResponseStillRefusesAnEmptyEnvelope(t *testing.T) {
	for _, body := range []string{
		`{"state":"s","vp_token":{}}`,
		`{"state":"s","vp_token":null}`,
	} {
		var response VPResponse
		assert.Errorf(t, json.Unmarshal([]byte(body), &response), "body %s", body)
	}
}
