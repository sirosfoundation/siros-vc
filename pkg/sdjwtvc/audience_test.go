package sdjwtvc

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// claimsFromJSON goes through encoding/json on purpose: that is how a
// KB-JWT payload actually reaches these helpers, and it is what turns a
// JSON array into []any rather than []string. Writing the map out by hand
// would test a shape no token produces.
func claimsFromJSON(t *testing.T, payload string) map[string]any {
	t.Helper()
	var claims map[string]any
	require.NoError(t, json.Unmarshal([]byte(payload), &claims))
	return claims
}

// TestAudienceMatchesTheArrayFormRFC7519Allows is the defect in #122.
//
// RFC 7519 section 4.1.3: "In the general case, the aud value is an array
// of case-sensitive strings... In the special case when the JWT has one
// audience, the aud value MAY be a single case-sensitive string."
func TestAudienceMatchesTheArrayFormRFC7519Allows(t *testing.T) {
	const us = "x509_hash:abc123"

	for name, payload := range map[string]string{
		"single string":       `{"aud": "x509_hash:abc123"}`,
		"array of one":        `{"aud": ["x509_hash:abc123"]}`,
		"array, we are first": `{"aud": ["x509_hash:abc123", "someone.else"]}`,
		"array, we are last":  `{"aud": ["someone.else", "x509_hash:abc123"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.True(t, AudienceMatches(claimsFromJSON(t, payload), us))
		})
	}
}

// TestAudienceDoesNotMatchSomeoneElse: the fix widens which shapes are
// read, not which values are accepted.
func TestAudienceDoesNotMatchSomeoneElse(t *testing.T) {
	const us = "x509_hash:abc123"

	for name, payload := range map[string]string{
		"a different string":     `{"aud": "someone.else"}`,
		"an array without us":    `{"aud": ["someone.else", "third.party"]}`,
		"an empty array":         `{"aud": []}`,
		"a prefix of our name":   `{"aud": "x509_hash:abc12"}`,
		"our name with a suffix": `{"aud": "x509_hash:abc1234"}`,
		"different case":         `{"aud": "X509_HASH:ABC123"}`,
		"a number":               `{"aud": 42}`,
		"an object":              `{"aud": {"id": "x509_hash:abc123"}}`,
		"a nested array":         `{"aud": [["x509_hash:abc123"]]}`,
		// Malformed: an array holding a non-string is not an aud claim.
		// Keeping the entries that happen to be strings would accept a
		// token whose audience this package cannot actually read.
		"us beside a number":  `{"aud": ["x509_hash:abc123", 42]}`,
		"us after a null":     `{"aud": [null, "x509_hash:abc123"]}`,
		"us beside an object": `{"aud": ["x509_hash:abc123", {"id": "x"}]}`,
		"null":                `{"aud": null}`,
		"absent":              `{"nonce": "n"}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, AudienceMatches(claimsFromJSON(t, payload), us))
		})
	}
}

// TestAudienceNeverMatchesAnEmptyExpectation. A caller that means "do not
// check" must not call this; answering true would turn a skipped check
// into a passed one, which is how an unchecked audience looks like a
// verified one.
func TestAudienceNeverMatchesAnEmptyExpectation(t *testing.T) {
	assert.False(t, AudienceMatches(claimsFromJSON(t, `{"aud": ""}`), ""))
	assert.False(t, AudienceMatches(claimsFromJSON(t, `{"aud": "anyone"}`), ""))
	assert.False(t, AudienceMatches(claimsFromJSON(t, `{}`), ""))
}

// TestAudienceValuesSeparatesAbsentFromUnreadable keeps the two apart, so
// a refusal can say "named nobody" rather than "named someone else".
func TestAudienceValuesSeparatesAbsentFromUnreadable(t *testing.T) {
	names, present := AudienceValues(claimsFromJSON(t, `{"nonce": "n"}`))
	assert.False(t, present, "absent")
	assert.Empty(t, names)

	names, present = AudienceValues(claimsFromJSON(t, `{"aud": 42}`))
	assert.True(t, present, "present but not a name")
	assert.Empty(t, names)

	names, present = AudienceValues(claimsFromJSON(t, `{"aud": ["a", 42, "b"]}`))
	assert.True(t, present, "a malformed array is still present")
	assert.Empty(t, names,
		"an array holding a non-string is not an aud claim, so none of it is read")
}

// TestAudienceValuesReadsAGoStringSlice covers the form a caller building
// claims in Go produces, which encoding/json never does.
func TestAudienceValuesReadsAGoStringSlice(t *testing.T) {
	names, present := AudienceValues(map[string]any{"aud": []string{"a", "b"}})
	assert.True(t, present)
	assert.Equal(t, []string{"a", "b"}, names)
	assert.True(t, AudienceMatches(map[string]any{"aud": []string{"a", "b"}}, "b"))
}

// TestDescribeAudienceNamesTheProblem. Each case sends the reader
// somewhere different, so the refusal has to tell them apart - the string
// compare these helpers replaced reported all of them as a mismatch
// against an empty value.
func TestDescribeAudienceNamesTheProblem(t *testing.T) {
	for payload, want := range map[string]string{
		`{"nonce": "n"}`:          "no aud claim",
		`{"aud": 42}`:             "not a string or array of strings",
		`{"aud": null}`:           "not a string or array of strings",
		`{"aud": ["ok", 42]}`:     "not a string or array of strings",
		`{"aud": []}`:             "names nobody",
		`{"aud": ["a", "b"]}`:     "got a, b",
		`{"aud": "someone.else"}`: "got someone.else",
	} {
		t.Run(payload, func(t *testing.T) {
			assert.Contains(t, DescribeAudience(claimsFromJSON(t, payload)), want)
		})
	}
}
