package httphelpers

import (
	"strconv"
	"strings"
)

// PrefersJSON reports whether an Accept header ranks application/json
// strictly above text/html.
//
// gin's NegotiateFormat decides a different question. It returns the first
// offered type the header finds acceptable, and a browser's
// "text/html,...,*/*;q=0.8" accepts application/json through the */* range -
// so offering JSON first hands JSON to every browser. An endpoint that
// serves a page to people and data to integrators has to compare the two,
// not ask whether JSON is acceptable at all.
//
// Strictly above, so that everything which expresses no preference - no
// header, "*/*" from curl, a browser listing both - keeps the page it has
// always been served. Asking for data is deliberate: send
// "Accept: application/json".
func PrefersJSON(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}
	return acceptQuality(accept, "application", "json") > acceptQuality(accept, "text", "html")
}

// Media-range specificity: "type/subtype" outranks "type/*", which outranks
// "*/*", whatever q each carries.
const (
	specificityNone = iota
	specificityAny
	specificityType
	specificityExact
)

// acceptQuality returns the q value an Accept header gives one media type,
// taken from the most specific range that matches it. 0 means the header
// does not accept it.
func acceptQuality(accept, mediaType, subType string) float64 {
	bestQuality, bestSpecificity := 0.0, specificityNone

	for _, entry := range splitOutsideQuotes(accept, ',') {
		parts := splitOutsideQuotes(strings.TrimSpace(entry), ';')

		specificity := specificityNone
		switch strings.ToLower(strings.TrimSpace(parts[0])) {
		case mediaType + "/" + subType:
			specificity = specificityExact
		case mediaType + "/*":
			specificity = specificityType
		case "*/*":
			specificity = specificityAny
		default:
			continue
		}
		if specificity < bestSpecificity {
			continue
		}

		quality := 1.0
		for _, param := range parts[1:] {
			name, value, found := strings.Cut(strings.TrimSpace(param), "=")
			if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			// RFC 9110 says to ignore a parameter that will not parse,
			// not the range carrying it. Out of range counts as will not
			// parse: a qvalue is 0 to 1 (RFC 9110 12.4.2), so "q=2" is not a
			// stronger preference than q=1, it is not a qvalue at all - and
			// reading it as 2 would let a malformed header outrank a
			// well-formed one and flip /authorize to JSON. The same bound
			// the Accept-Language parser in rendering.go applies, which also
			// excludes NaN and the infinities.
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && parsed >= 0 && parsed <= 1 {
				quality = parsed
			}
		}

		// A more specific range wins even when its q is lower, which is how
		// "*/*;q=1, text/html;q=0" refuses HTML while accepting the rest.
		if specificity > bestSpecificity || quality > bestQuality {
			bestQuality, bestSpecificity = quality, specificity
		}
	}

	return bestQuality
}

// splitOutsideQuotes splits s on sep, ignoring a separator that falls
// inside a quoted-string (RFC 9110 5.6.4) or is backslash-escaped within
// one.
//
// A media range's parameters may carry quoted values, and a quoted value
// may contain a comma or a semicolon:
//
//	text/html;profile="https://example.com/a,b";q=0, application/json;q=0.9
//
// Splitting that on every comma detached `q=0` from text/html, left it as
// a range of its own that matches nothing, and gave HTML the default
// quality of 1 - so a client that said "not HTML, JSON please" was served
// HTML. Splitting on every semicolon has the same shape inside one range.
func splitOutsideQuotes(s string, sep byte) []string {
	var out []string
	start, quoted, escaped := 0, false, false
	for i := range len(s) {
		switch {
		case escaped:
			escaped = false
		case quoted && s[i] == '\\':
			escaped = true
		case s[i] == '"':
			quoted = !quoted
		case s[i] == sep && !quoted:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
