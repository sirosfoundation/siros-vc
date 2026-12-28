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
	"sort"
	"strings"

	gojose "github.com/go-jose/go-jose/v4"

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
//
// How much that catches depends on the scheme. A file is created and a
// unix socket is dialled, so an unwritable path or a collector that is
// not listening fails here. An https destination is only parsed:
// emit.Open builds an HTTP client for it and does not contact the
// collector, so a wrong host, an expired certificate or a collector
// that is down is discovered at the first record instead - as a
// delivery failure, which fail_closed then turns into a refusal to
// issue. Startup says the destination is well formed, not that the
// collector answers.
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
	alg := opaque.Algs()[0]
	if err := verifiableByReaders(alg); err != nil {
		return nil, err
	}
	joseSigner, err := set.NewOpaqueSigner(opaque, alg, signer.KeyID())
	if err != nil {
		return nil, fmt.Errorf("building the audit signer: %w", err)
	}

	// The claim policy is checked before the destination is opened, not
	// after. Opening a file destination can start a periodic-sync
	// goroutine, and there is no sink to close on a path that returns
	// without one - so a configuration this function is going to refuse
	// should be refused before anything is acquired.
	policy, err := claimPolicy(ac.Claims)
	if err != nil {
		return nil, err
	}

	sink, err := emit.FromConfig(emit.AuditCfg{
		Destination: ac.Destination,
		FailClosed:  ac.FailClosed,
	})
	if err != nil {
		return nil, fmt.Errorf("opening the audit destination %q: %w", ac.Destination, err)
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

// auditVerifiableAlgs is every signature algorithm a reader of these
// records can actually verify.
//
// set.Parse hands go-jose a closed list of accepted algorithms -
// ES256, ES384, PS256 and EdDSA in go-siros-set v0.4.0 - and refuses
// anything else before it looks at the signature. pkg/jose's adapter
// will sign with more than that: it carries RS256, RS384, RS512 and
// ES512 too, because those are algorithms a pki.Signer may report.
//
// The overlap is what belongs here. An issuer whose key reports RS256
// would otherwise start, sign, and fill a chain with records that the
// library written to read them cannot parse - evidence that is
// permanent, tamper-evident, and worthless. Better to refuse at
// startup, where an operator can still choose a different key.
//
// PS256 and EdDSA are missing from the other side: a reader accepts
// them but this adapter cannot produce them, so they are not listed.
// TestTheVerifiableSetIsExactlyWhatReadersAccept measures all of this
// against set.Parse rather than trusting this comment, so a library
// bump that widens or narrows the reader shows up as a failing test.
var auditVerifiableAlgs = map[gojose.SignatureAlgorithm]bool{
	gojose.ES256: true,
	gojose.ES384: true,
}

// verifiableByReaders refuses an algorithm whose records could not be
// read back.
func verifiableByReaders(alg gojose.SignatureAlgorithm) error {
	if auditVerifiableAlgs[alg] {
		return nil
	}
	accepted := make([]string, 0, len(auditVerifiableAlgs))
	for a := range auditVerifiableAlgs {
		accepted = append(accepted, string(a))
	}
	sort.Strings(accepted)
	return fmt.Errorf(
		"the audit signing key uses %s, which go-siros-set cannot verify; "+
			"records signed with it would be unreadable evidence. "+
			"Use a key whose algorithm is one of %s",
		alg, strings.Join(accepted, ", "))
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
				"say claims.hash: true with a salt to record matched identities as salted digests, " +
				"or claims.hash: false with claims.include naming the claims to record in the clear")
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
