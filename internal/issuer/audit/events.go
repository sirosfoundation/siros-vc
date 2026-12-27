package audit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sirosfoundation/go-siros-set/set"
)

// CredentialIssued records a credential leaving the issuer, with the
// status-list entry and the identity it was issued against, so a
// consumer can drive a revocation backend from the audit stream alone.
//
// claims are the values the issuer matched the subject on. What of them
// reaches the record is the deployment's policy, not this call site's:
// see model.AuditClaims.
func (s *Service) CredentialIssued(subject string, c set.CredentialIssued, claims map[string]any) error {
	if !s.Enabled() {
		return nil
	}
	// Only under hashing. Where values are recorded in the clear they
	// are copied through untouched and nothing can refuse them, so
	// rewriting the spelling there would edit a recorded value for no
	// reason.
	if s.policy.Hash {
		claims = canonicalNumbers(claims, s.policy.Include)
	}
	if err := s.emitter.EmitCredentialIssued(subject, c, claims, s.policy); err != nil {
		// A failure here is one of two things, and they are not
		// reported alike. Signing and delivery failures say nothing
		// about the subject, so they go back as they came. A failure to
		// prepare a claim says which value it choked on, and
		// go-siros-set puts that value in the message - "cannot hash
		// the non-integer number 12345.67" names a salary that the
		// deployment turned hashing on precisely to keep out of durable
		// storage, and the caller logs this. So where the claims are
		// what the policy refused, the claims are what this reports:
		// the names, and nothing of the values.
		if refused := s.refusedClaims(claims); len(refused) > 0 {
			return fmt.Errorf(
				"the audit claim policy cannot record %s "+
					"(value withheld: this error is logged, and the policy hashes claims to keep them out of logs). "+
					"Hashing covers strings, booleans and integers; a value whose canonical form is not reproducible "+
					"across runtimes - a fractional number, say - would hash to a digest no consumer could recompute. "+
					"Name the identity claims to record in issuer.audit_log.claims.include",
				strings.Join(quoted(refused), ", "))
		}
		return err
	}
	return nil
}

// refusedClaims names the claims this service's policy cannot prepare.
//
// Each is offered to the policy on its own, so the answer is a list of
// names rather than whichever one the library happened to reach first,
// and so no string has to be parsed out of an error to find them. A
// claim the policy's allowlist excludes is never prepared and so is
// never refused.
//
// This runs only after an emit has already failed, so the duplicated
// hashing costs nothing on the path that works.
func (s *Service) refusedClaims(claims map[string]any) []string {
	var refused []string
	for name, v := range claims {
		if _, err := s.policy.Apply(map[string]any{name: v}); err != nil {
			refused = append(refused, name)
		}
	}
	sort.Strings(refused)
	return refused
}

func quoted(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strconv.Quote(n)
	}
	return out
}

// canonicalNumbers rewrites integers that arrived spelled as decimals.
//
// The document data is decoded with UseNumber so that an identifier
// larger than 2^53 survives to be hashed exactly. That decoder keeps the
// literal text, and go-siros-set hashes a number by its integer value,
// refusing anything it cannot read as one - so "18.0" and "1e3", both
// perfectly good JSON for integers and both accepted credential inputs,
// arrive as text its parser rejects. Under fail_closed that refuses to
// issue a credential over the spelling of a number in it.
//
// Rewriting them to their plain integer form is not a change of value:
// the digest go-siros-set takes is over the integer, so 18, 18.0 and
// 1e3 all hash alike by design, which is the property a consumer
// recomputing the digest depends on. A number that is not an integer, or
// one too large for the library to read as one, is left exactly as it
// came - inventing a canonical form for it here would produce digests
// that only this issuer could reproduce.
//
// Claims the allowlist excludes are left untouched: they are never
// recorded, so normalising them is work done on an attacker's input for
// a value that is about to be thrown away.
//
// Nothing here is modified in place. The claims belong to the caller,
// and a record is not the place to find out that building it edited the
// credential it describes.
func canonicalNumbers(claims map[string]any, include []string) map[string]any {
	if len(claims) == 0 {
		return claims
	}
	out := make(map[string]any, len(claims))
	for k, v := range claims {
		out[k] = v
	}
	if len(include) > 0 {
		for _, name := range include {
			if v, ok := out[name]; ok {
				out[name] = canonicalise(v)
			}
		}
		return out
	}
	for k, v := range out {
		out[k] = canonicalise(v)
	}
	return out
}

func canonicalise(v any) any {
	switch t := v.(type) {
	case json.Number:
		return canonicalNumber(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = canonicalise(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = canonicalise(e)
		}
		return out
	default:
		return v
	}
}

func canonicalNumber(n json.Number) json.Number {
	// Already in a form the library reads as an integer. Leave the text
	// alone: it hashes by value, so "-0" and "0" agree without help.
	if _, err := n.Int64(); err == nil {
		return n
	}
	if _, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
		return n
	}
	s, ok := integerText(n.String())
	if !ok {
		return n
	}
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return json.Number(s)
	}
	if _, err := strconv.ParseUint(s, 10, 64); err == nil {
		return json.Number(s)
	}
	return n
}

// maxIntegerDigits is what an unsigned 64-bit integer takes to write:
// 18446744073709551615. Past that, go-siros-set cannot read the number
// as an integer however it is spelled, so there is nothing to gain by
// building the digits.
const maxIntegerDigits = 20

// integerText returns the plain integer spelling of a JSON number
// literal, if it has one.
//
// Textual, and bounded by the length of the literal. The obvious
// implementation - hand the text to big.Rat and ask whether it is an
// integer - answers correctly but builds the number first: "1e-1000000"
// is ten bytes of document data that construct a denominator of
// 10^1000000, measured at 15ms of CPU and 2.8MiB, for every such claim,
// and the answer is then no. Nothing below expands a power of ten.
//
// What is bounded is the size of the answer, not the exponent. An
// exponent is only large in a way that matters relative to the digits
// it is applied to: "1" followed by a thousand zeros with e-1000 after
// it is the integer 1, and 1e-1000000 is not an integer at all. Reading
// the exponent's length alone cannot tell those apart, and refusing the
// first would be the same fault this normalisation exists to fix - a
// credential withheld over the spelling of a number in it.
//
// So the exponent saturates at a magnitude just past the literal's own
// length. Beyond that there are not enough digits in the literal to
// cancel it, so the clamped value and the true one give the same answer,
// and no number has to be parsed that might not fit an int.
func integerText(lit string) (string, bool) {
	s := lit
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}

	mantissa, expDigits, negExp := s, "", false
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		mantissa = s[:i]
		e := s[i+1:]
		switch {
		case strings.HasPrefix(e, "+"):
			e = e[1:]
		case strings.HasPrefix(e, "-"):
			e, negExp = e[1:], true
		}
		if e == "" || !allDigits(e) {
			return "", false
		}
		expDigits = strings.TrimLeft(e, "0")
	}

	intPart, fracPart := mantissa, ""
	if i := strings.IndexByte(mantissa, '.'); i >= 0 {
		intPart, fracPart = mantissa[:i], mantissa[i+1:]
	}
	digits := intPart + fracPart
	if digits == "" || !allDigits(digits) {
		return "", false
	}

	trimmed := strings.TrimLeft(digits, "0")
	if trimmed == "" {
		// Zero is zero however it is spelled, and this is the one case
		// where the exponent's size does not have to be read at all.
		return "0", true
	}

	// Past this, the exponent cannot be cancelled by the digits present.
	limit := len(lit) + maxIntegerDigits + 1
	exp := 0
	if expDigits != "" {
		switch v, err := strconv.Atoi(expDigits); {
		case len(expDigits) > 9 || err != nil || v > limit:
			exp = limit
		default:
			exp = v
		}
		if negExp {
			exp = -exp
		}
	}

	// Where the point sits, counted in digits from the right.
	shift := exp - len(fracPart)

	switch {
	case shift > 0:
		// Bounded by the saturation above: shift cannot exceed the
		// literal's own length by more than maxIntegerDigits, so this
		// is at worst proportional to text the request already carried.
		// The length check below is what refuses the result.
		trimmed += strings.Repeat("0", shift)
	case shift < 0:
		drop := -shift
		if drop > len(trimmed) || strings.Trim(trimmed[len(trimmed)-drop:], "0") != "" {
			// Something after the point that is not a zero: a fraction,
			// and no integer spelling of it exists.
			return "", false
		}
		trimmed = trimmed[:len(trimmed)-drop]
		if trimmed == "" {
			return "0", true
		}
	}
	if len(trimmed) > maxIntegerDigits {
		return "", false
	}
	if neg {
		return "-" + trimmed, true
	}
	return trimmed, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CredentialFailed records an issuance that did not happen.
//
// A refusal is as much a part of the account as a success: a run of them
// is how an attack on an issuer looks from the audit log.
func (s *Service) CredentialFailed(subject string, data map[string]any) error {
	return s.emit(set.EventCredentialFailed, subject, data)
}

// VPAccepted records a presentation the verifier accepted.
func (s *Service) VPAccepted(subject string, data map[string]any) error {
	return s.emit(set.EventVPAccepted, subject, data)
}

// VPRejected records a presentation the verifier refused.
func (s *Service) VPRejected(subject string, data map[string]any) error {
	return s.emit(set.EventVPRejected, subject, data)
}

// StatusAllocated records a status-list index being handed out.
func (s *Service) StatusAllocated(subject string, data map[string]any) error {
	return s.emit(set.EventStatusAllocated, subject, data)
}

// StatusRevoked records a credential being revoked.
func (s *Service) StatusRevoked(subject string, data map[string]any) error {
	return s.emit(set.EventStatusRevoked, subject, data)
}

// AdminAccess records an administrative action.
func (s *Service) AdminAccess(subject string, data map[string]any) error {
	return s.emit(set.EventAdminAccess, subject, data)
}

// emit is the one path every event above takes, so a disabled service
// and a missing subject behave the same way whichever is called.
func (s *Service) emit(uri set.EventURI, subject string, data map[string]any) error {
	if !s.Enabled() {
		return nil
	}
	if data == nil {
		data = map[string]any{}
	}
	if subject == "" {
		return s.emitter.Emit(uri, data)
	}
	return s.emitter.EmitWithSubject(uri, subject, data)
}
