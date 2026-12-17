package sdjwtvc

import "fmt"

// keyBindingAudience is the "aud" claim of a Key Binding JWT, read once so
// every caller agrees on it.
//
// RFC 9901 section 4.3 is narrower than RFC 7519 here, deliberately:
//
//	aud: REQUIRED. The value MUST be a single string that identifies
//	the intended receiver of the Key Binding JWT.
//
// RFC 7519 section 4.1.3 lets a general JWT name an array of audiences,
// and a receiver identifies itself with any member. A Key Binding JWT is
// not a general JWT: it proves possession to ONE receiver for ONE
// presentation, so there is one name and the Holder chose it.
//
// Which is why these helpers say keyBinding. Used on an access token they
// would refuse a perfectly legal multi-audience value; used here, the
// array form is a non-conforming proof and refusing it is the point.
type keyBindingAudience struct {
	// present is false only when there is no aud member at all.
	present bool
	// conforming is false when aud is there but is not a single string:
	// an array, a number, null, an object.
	conforming bool
	// name is the receiver it identifies, meaningful only if conforming.
	name string
}

func readKeyBindingAudience(claims map[string]any) keyBindingAudience {
	raw, present := claims["aud"]
	if !present {
		return keyBindingAudience{}
	}

	name, ok := raw.(string)
	if !ok {
		return keyBindingAudience{present: true}
	}
	return keyBindingAudience{present: true, conforming: true, name: name}
}

// KeyBindingAudienceMatches reports whether a Key Binding JWT's "aud"
// claim names expected, in the shape RFC 9901 section 4.3 requires: a
// single string, equal to the receiver.
//
// An empty expected audience never matches. Callers that mean "do not
// check" must not call this at all - answering true would turn a skipped
// check into a passed one.
func KeyBindingAudienceMatches(claims map[string]any, expected string) bool {
	if expected == "" {
		return false
	}

	aud := readKeyBindingAudience(claims)
	return aud.conforming && aud.name == expected
}

// DescribeKeyBindingAudience says what the "aud" claim holds, for a
// refusal.
//
// Three cases, kept apart because they send the reader somewhere
// different: no claim at all, a claim of the wrong JSON type, and a claim
// naming another receiver. A plain string compare collapsed all three
// into "got " followed by nothing, which reads as a bug in the verifier
// rather than a fact about the proof - and in one caller the wrong-type
// case was reported as the claim being absent, sending the deployer to
// look for a value that was right there.
func DescribeKeyBindingAudience(claims map[string]any) string {
	aud := readKeyBindingAudience(claims)
	switch {
	case !aud.present:
		return "but there is no aud claim"
	case !aud.conforming:
		return fmt.Sprintf(
			"but its aud claim is %s; RFC 9901 section 4.3 requires a single string",
			jsonKindOf(claims["aud"]))
	default:
		return "got " + aud.name
	}
}

// jsonKindOf names a decoded JSON value the way the document spelled it,
// not the way Go holds it: a deployer comparing against their own token
// reads "an array", not "[]interface {}".
func jsonKindOf(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "a boolean"
	case float64, int, int64:
		return "a number"
	case []any, []string:
		return "an array"
	case map[string]any:
		return "an object"
	default:
		return fmt.Sprintf("%T", v)
	}
}
