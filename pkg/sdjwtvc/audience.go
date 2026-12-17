package sdjwtvc

import (
	"fmt"
	"strings"
)

// audienceClaim is what the "aud" member of a JWT holds, read once so
// every caller agrees on it.
type audienceClaim struct {
	// present is false only when there is no aud member at all.
	present bool
	// wellFormed is false when aud is there but is not a string or an
	// array of strings, which RFC 7519 section 4.1.3 are the only two
	// things it may be.
	wellFormed bool
	// names is what it names, empty unless wellFormed.
	names []string
}

// readAudience reads the "aud" member in both the forms RFC 7519 section
// 4.1.3 allows: a single StringOrURI, or an array of them.
//
// A malformed claim is reported as malformed rather than salvaged. An
// array holding a non-string - [“verifier”, 42] - is not an aud claim,
// and keeping the entries that happen to be strings would accept a token
// whose audience this package cannot actually read. Nothing legitimate
// produces one, so the only party it helps is the one probing for a
// verifier that will meet it half way.
func readAudience(claims map[string]any) audienceClaim {
	raw, present := claims["aud"]
	if !present {
		return audienceClaim{}
	}

	switch v := raw.(type) {
	case string:
		return audienceClaim{present: true, wellFormed: true, names: []string{v}}
	case []string:
		return audienceClaim{present: true, wellFormed: true, names: v}
	case []any:
		names := make([]string, 0, len(v))
		for _, entry := range v {
			name, ok := entry.(string)
			if !ok {
				return audienceClaim{present: true}
			}
			names = append(names, name)
		}
		return audienceClaim{present: true, wellFormed: true, names: names}
	default:
		return audienceClaim{present: true}
	}
}

// AudienceValues returns the names the JWT "aud" claim carries, and
// whether the claim was present at all.
//
// RFC 7519 section 4.1.3 defines aud as either a single StringOrURI or an
// array of them. Reading it as a string alone refuses the array form,
// which is a legal key binding JWT, and refuses it with an error saying
// the audience is missing - sending the deployer to look at a value that
// was there and correct.
//
// A present but malformed claim returns no names, so a caller comparing
// against them refuses rather than matches.
func AudienceValues(claims map[string]any) ([]string, bool) {
	aud := readAudience(claims)
	return aud.names, aud.present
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

	aud := readAudience(claims)
	if !aud.wellFormed {
		return false
	}

	for _, name := range aud.names {
		if name == expected {
			return true
		}
	}
	return false
}

// DescribeAudience says what the "aud" claim holds, for a refusal.
//
// Four cases, kept apart because they send the reader somewhere
// different: no claim at all, a claim that is not a string or array of
// strings, a well-formed claim naming nobody, and one naming other
// parties. The string compare these helpers replaced collapsed all of
// them into "got " followed by nothing, which reads as a bug in the
// verifier rather than a fact about the token.
func DescribeAudience(claims map[string]any) string {
	aud := readAudience(claims)
	switch {
	case !aud.present:
		return "but there is no aud claim"
	case !aud.wellFormed:
		return fmt.Sprintf("but the aud claim is %T, not a string or array of strings", claims["aud"])
	case len(aud.names) == 0:
		return "but the aud claim names nobody"
	default:
		return "got " + strings.Join(aud.names, ", ")
	}
}
