package sdjwtvc

import "strings"

// AudienceValues returns the JWT "aud" claim as the list of names it
// carries, and whether the claim was present at all.
//
// RFC 7519 section 4.1.3 defines aud as either a single StringOrURI or an
// array of them. Reading it as a string alone refuses the array form,
// which is a legal key binding JWT, and refuses it with an error saying
// the audience is missing - sending the deployer to look at a value that
// was there and correct.
//
// Present-but-unreadable is reported as present with no names, so a
// caller can tell "the token named someone else" from "the token named
// nobody" and say so. A non-string element is dropped rather than
// stringified: the check that follows is an equality test, and a value
// that was not a string cannot be the audience we advertised.
func AudienceValues(claims map[string]any) ([]string, bool) {
	raw, present := claims["aud"]
	if !present {
		return nil, false
	}

	switch v := raw.(type) {
	case string:
		return []string{v}, true
	case []string:
		return v, true
	case []any:
		names := make([]string, 0, len(v))
		for _, entry := range v {
			if name, ok := entry.(string); ok {
				names = append(names, name)
			}
		}
		return names, true
	default:
		return nil, true
	}
}

// AudienceMatches reports whether the "aud" claim names expected.
//
// Membership, not equality, because that is what RFC 7519 section 4.1.3
// asks: the receiving party has to identify itself with a value in the
// claim. A token addressed to several parties is still addressed to each
// of them.
//
// An empty expected audience never matches. Callers that mean "do not
// check" must not call this at all - answering true would turn a skipped
// check into a passed one.
func AudienceMatches(claims map[string]any, expected string) bool {
	if expected == "" {
		return false
	}

	names, present := AudienceValues(claims)
	if !present {
		return false
	}

	for _, name := range names {
		if name == expected {
			return true
		}
	}
	return false
}

// describeAudience says what the "aud" claim holds, for a refusal.
//
// Three cases, kept apart because they send the reader somewhere
// different: no claim at all, a claim naming nobody, and a claim naming
// other parties. The string compare these helpers replaced collapsed all
// three into "got " followed by nothing, which reads as a bug in the
// verifier rather than a fact about the token.
func describeAudience(claims map[string]any) string {
	names, present := AudienceValues(claims)
	switch {
	case !present:
		return "but the key binding JWT carries no aud claim"
	case len(names) == 0:
		return "but the key binding JWT's aud claim names nobody"
	default:
		return "got " + strings.Join(names, ", ")
	}
}
