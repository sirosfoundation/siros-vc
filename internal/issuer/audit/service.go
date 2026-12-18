// Package audit emits RFC 8417 security event tokens for the things an
// issuer does that someone may later have to account for.
//
// Each record is signed with the service's own key and carries the hash
// of the record before it, so a reader can tell whether any were removed
// or reordered - which a JSON-lines file cannot. The same format comes
// out of the Rust side of the stack, so one collector verifies both.
package audit

import (
	"context"
	"fmt"

	"github.com/sirosfoundation/go-siros-set/emit"
	"github.com/sirosfoundation/go-siros-set/set"

	vcjose "github.com/sirosfoundation/siros-vc/pkg/jose"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/pki"
)

// Service emits audit records.
//
// A disabled service is not nil and not a special case at the call
// sites: every method on it succeeds and does nothing. Audit calls
// scattered through request paths are exactly where a nil check gets
// forgotten, and forgetting one would panic in the middle of issuing a
// credential.
type Service struct {
	log        *logger.Log
	emitter    *emit.Emitter
	policy     set.ClaimPolicy
	failClosed bool
	enabled    bool
}

// New builds the audit service from configuration.
//
// The destination is opened here rather than lazily, so a deployment
// that named something unusable is told at startup instead of at the
// first credential it tries to issue.
func New(cfg *model.Cfg, signer pki.Signer, issuer string, log *logger.Log) (*Service, error) {
	l := log.New("audit")

	ac := auditCfg(cfg)
	if ac == nil || !ac.Enable {
		l.Info("Audit log disabled")
		return &Service{log: l, enabled: false}, nil
	}
	if signer == nil {
		return nil, fmt.Errorf("audit logging is enabled but no signing key is available; records would be unverifiable")
	}
	if issuer == "" {
		return nil, fmt.Errorf("audit logging is enabled but the issuer identifier is empty; records would not say who made them")
	}

	opaque, err := vcjose.NewOpaqueSigner(signer)
	if err != nil {
		return nil, fmt.Errorf("preparing the audit signing key: %w", err)
	}
	joseSigner, err := set.NewOpaqueSigner(opaque, opaque.Algs()[0], signer.KeyID())
	if err != nil {
		return nil, fmt.Errorf("building the audit signer: %w", err)
	}

	sink, err := emit.FromConfig(emit.AuditCfg{
		Destination: ac.Destination,
		FailClosed:  ac.FailClosed,
	})
	if err != nil {
		return nil, fmt.Errorf("opening the audit destination %q: %w", ac.Destination, err)
	}

	policy, err := claimPolicy(ac.Claims)
	if err != nil {
		return nil, err
	}

	l.Info("Audit log enabled", "destination", ac.Destination,
		"fail_closed", ac.FailClosed, "hash_claims", policy.Hash)

	return &Service{
		log: l,
		emitter: emit.New(issuer, joseSigner,
			emit.WithSink(sink),
			emit.WithFailClosed(ac.FailClosed),
		),
		policy:     policy,
		failClosed: ac.FailClosed,
		enabled:    true,
	}, nil
}

// claimPolicy turns the deployment's claim configuration into the
// library's policy.
//
// Hashing without a salt is refused rather than warned about. A personal
// number is a small search space, so an unsalted digest of one is barely
// a secret - and because these records are signed and chained, a digest
// written today cannot be taken back out. This configuration is new, so
// nothing is broken by being strict about it now.
func claimPolicy(c *model.AuditClaims) (set.ClaimPolicy, error) {
	if c == nil {
		return set.ClaimPolicy{}, fmt.Errorf(
			"audit logging is enabled but issuer.audit_log.claims is unset; " +
				"say claims.hash with a salt to record matched identities as salted digests, " +
				"or claims.include: [] with hash: false to record none")
	}
	// BoolVal, not c.Hash: the field is a *bool so that an operator
	// turning hashing off is distinguishable from one who never
	// mentioned it. Unset means on.
	hash := model.BoolVal(c.Hash, true)
	if hash && c.Salt == "" {
		return set.ClaimPolicy{}, fmt.Errorf(
			"issuer.audit_log.claims.hash is on with no salt; identity claims are small search " +
				"spaces, so unsalted digests of them are reversible, and these records cannot be " +
				"rewritten once signed")
	}
	return set.ClaimPolicy{
		Include: c.Include,
		Hash:    hash,
		Salt:    c.Salt,
	}, nil
}

func auditCfg(cfg *model.Cfg) *model.AuditLog {
	if cfg == nil || cfg.Issuer == nil {
		return nil
	}
	return cfg.Issuer.AuditLog
}

// Enabled reports whether records are being written.
func (s *Service) Enabled() bool { return s != nil && s.enabled }

// FailClosed reports whether the caller must refuse an operation it
// could not audit.
func (s *Service) FailClosed() bool { return s != nil && s.failClosed }

// Close releases the destination.
func (s *Service) Close(_ context.Context) error {
	if !s.Enabled() {
		return nil
	}
	return s.emitter.Close()
}
