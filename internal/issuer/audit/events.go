package audit

import (
	"encoding/json"
	"fmt"
	"math/big"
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
		claims = canonicalNumbers(claims)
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
func canonicalNumbers(v any) map[string]any {
	m, _ := canonicalise(v).(map[string]any)
	return m
}

func canonicalise(v any) any {
	switch t := v.(type) {
	case json.Number:
		return canonicalNumber(t)
	case map[string]any:
		for k, e := range t {
			t[k] = canonicalise(e)
		}
		return t
	case []any:
		for i, e := range t {
			t[i] = canonicalise(e)
		}
		return t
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
	r, ok := new(big.Rat).SetString(n.String())
	if !ok || !r.IsInt() {
		return n
	}
	i := r.Num()
	if !i.IsInt64() && !i.IsUint64() {
		return n
	}
	return json.Number(i.String())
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
