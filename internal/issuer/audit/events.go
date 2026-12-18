package audit

import (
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
	return s.emitter.EmitCredentialIssued(subject, c, claims, s.policy)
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
