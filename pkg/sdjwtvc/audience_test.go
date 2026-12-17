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

// TestKeyBindingAudienceMustBeASingleString pins RFC 9901 section 4.3:
//
//	aud: REQUIRED. The value MUST be a single string that identifies
//	the intended receiver of the Key Binding JWT.
//
// RFC 7519 section 4.1.3 lets a general JWT's aud be an array, and a
// receiver identify itself with any member. That is NOT the rule here,
// and the difference is the whole reason these helpers are named for key
// binding: a Key Binding JWT proves possession to one receiver for one
// presentation.
func TestKeyBindingAudienceMustBeASingleString(t *testing.T) {
	const us = "x509_hash:abc123"

	t.Run("the single string the RFC asks for", func(t *testing.T) {
		assert.True(t, KeyBindingAudienceMatches(claimsFromJSON(t, `{"aud": "x509_hash:abc123"}`), us))
	})

	// Every array form, including the ones that name us. Legal on an
	// access token; not on this.
	for name, payload := range map[string]string{
		"an array of one, naming us":   `{"aud": ["x509_hash:abc123"]}`,
		"an array naming us first":     `{"aud": ["x509_hash:abc123", "someone.else"]}`,
		"an array naming us last":      `{"aud": ["someone.else", "x509_hash:abc123"]}`,
		"an empty array":               `{"aud": []}`,
		"an array of one, naming them": `{"aud": ["someone.else"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, KeyBindingAudienceMatches(claimsFromJSON(t, payload), us),
				"RFC 9901 section 4.3 requires a single string, so an array is a non-conforming proof")
		})
	}
}

// TestKeyBindingAudienceDoesNotMatchSomeoneElse: the ordinary refusals,
// which the type rule above must not quietly swallow.
func TestKeyBindingAudienceDoesNotMatchSomeoneElse(t *testing.T) {
	const us = "x509_hash:abc123"

	for name, payload := range map[string]string{
		"a different string":     `{"aud": "someone.else"}`,
		"a prefix of our name":   `{"aud": "x509_hash:abc12"}`,
		"our name with a suffix": `{"aud": "x509_hash:abc1234"}`,
		"different case":         `{"aud": "X509_HASH:ABC123"}`,
		"a number":               `{"aud": 42}`,
		"an object":              `{"aud": {"id": "x509_hash:abc123"}}`,
		"null":                   `{"aud": null}`,
		"absent":                 `{"nonce": "n"}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, KeyBindingAudienceMatches(claimsFromJSON(t, payload), us))
		})
	}
}

// TestKeyBindingAudienceNeverMatchesAnEmptyExpectation. A caller that
// means "do not check" must not call this; answering true would turn a
// skipped check into a passed one, which is how an unchecked audience
// comes to look like a verified one.
func TestKeyBindingAudienceNeverMatchesAnEmptyExpectation(t *testing.T) {
	assert.False(t, KeyBindingAudienceMatches(claimsFromJSON(t, `{"aud": ""}`), ""))
	assert.False(t, KeyBindingAudienceMatches(claimsFromJSON(t, `{"aud": "anyone"}`), ""))
	assert.False(t, KeyBindingAudienceMatches(claimsFromJSON(t, `{}`), ""))
}

// TestDescribeKeyBindingAudienceNamesTheProblem is the half of #122 that
// survived reading the spec.
//
// Refusing an array was always right; saying "audience not found in key
// binding" about a claim that is present, or reporting a mismatch against
// an empty string, was not. Each case now sends the reader somewhere
// different, and the type case cites the rule it broke.
func TestDescribeKeyBindingAudienceNamesTheProblem(t *testing.T) {
	for payload, want := range map[string]string{
		`{"nonce": "n"}`:          "no aud claim",
		`{"aud": ["a"]}`:          "is an array",
		`{"aud": 42}`:             "is a number",
		`{"aud": null}`:           "is null",
		`{"aud": {"id": "a"}}`:    "is an object",
		`{"aud": true}`:           "is a boolean",
		`{"aud": "someone.else"}`: "got someone.else",
	} {
		t.Run(payload, func(t *testing.T) {
			assert.Contains(t, DescribeKeyBindingAudience(claimsFromJSON(t, payload)), want)
		})
	}

	// The wrong-type cases cite the rule, so a deployer reading the log
	// can check their own token against it rather than guess.
	assert.Contains(t, DescribeKeyBindingAudience(claimsFromJSON(t, `{"aud": ["a"]}`)),
		"RFC 9901 section 4.3 requires a single string")
}

// TestKeyBindingAudienceReadsAGoStringValue covers claims built in Go
// rather than decoded from JSON, which is how some callers assemble them.
func TestKeyBindingAudienceReadsAGoStringValue(t *testing.T) {
	assert.True(t, KeyBindingAudienceMatches(map[string]any{"aud": "a"}, "a"))
	assert.False(t, KeyBindingAudienceMatches(map[string]any{"aud": []string{"a", "b"}}, "a"),
		"a Go string slice is still an array, and still not what the RFC asks for")
}
