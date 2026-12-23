package db

import (
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/model"
)

// retentionSweepBatch bounds one sweep's delete, so a backlog is worked off
// over several passes instead of one statement holding locks over every due
// row at once.
const retentionSweepBatch = 500

// deletionDeadline returns when the datastore should stop holding a
// document, or nil when no configured rule produces a deadline for it.
//
// It is recomputed from scratch at each anchor event rather than being
// moved from its stored value, so the answer always follows the
// configuration in force now. issuedAt is the moment an issuance completed,
// and nil everywhere else - a write knows the document's validity but not
// whether it will ever be issued.
//
// The earliest deadline wins, which is what makes "on_issuance+7D,
// on_expiry+30D" mean a week after collection OR a month after it stops
// being issuable, whichever comes first.
func deletionDeadline(cfg *model.Cfg, meta *model.MetaData, issuedAt *time.Time) (*time.Time, error) {
	// cfg.APIGW is nil on the issuer and registry, which share this
	// package's Service, and in a hand-built test config. No APIGW
	// configuration means no retention configuration, so nothing is
	// scheduled - the reading that takes nothing away.
	if cfg == nil || cfg.APIGW == nil || meta == nil {
		return nil, nil
	}
	retention, err := cfg.APIGW.DataSources.Datastore.RetentionForScope(meta.Scope)
	if err != nil {
		return nil, err
	}
	if retention.Indefinite() {
		return nil, nil
	}

	var earliest *time.Time
	consider := func(rule model.RetentionRule, anchor time.Time) {
		deadline := rule.DeadlineFrom(anchor)
		if earliest == nil || deadline.Before(*earliest) {
			earliest = &deadline
		}
	}

	// An on_expiry rule says nothing about a document with no expiry, and
	// most documents have none. Those are kept, which is the same answer
	// they got before any of this existed.
	if rule, ok := retention.RuleFor(model.RetentionOnExpiry); ok && meta.ValidNotAfter != nil {
		consider(rule, meta.ValidNotAfter.UTC())
	}
	if rule, ok := retention.RuleFor(model.RetentionOnIssuance); ok && issuedAt != nil {
		consider(rule, issuedAt.UTC())
	}
	if earliest == nil {
		return nil, nil
	}
	utc := earliest.UTC()
	return &utc, nil
}

// stampDeletionDeadline writes the deadline a write produces onto a
// document, replacing anything the request carried.
//
// A write recomputes from the document's own validity and does not carry an
// issuance deadline over from before: replacing a document's content makes
// it a different document, and deriving its retention from what it now
// holds is the honest reading. Under the default that moves nothing, since
// the deadline comes from valid_not_after either way.
func stampDeletionDeadline(cfg *model.Cfg, doc *model.CompleteDocument) error {
	if doc == nil || doc.Meta == nil {
		return nil
	}
	deadline, err := deletionDeadline(cfg, doc.Meta, nil)
	if err != nil {
		return err
	}
	doc.Meta.DeleteAfter = deadline
	return nil
}

// RetentionScopes names the datastore scopes a backfill covers.
//
// An include-list is not enough. RetentionForScope deliberately answers for
// scopes the configuration never names - a datastore holds documents under
// scopes that were configured once and removed, or that are not configured
// yet - and those documents are held under the datastore default like any
// other. When that default carries the rule, the backfill has to reach
// every scope and name as exceptions only the explicit overrides that do
// not carry it.
type RetentionScopes struct {
	// All covers every scope in storage except those in Except.
	All bool
	// Except are the scopes to skip, and are read only when All is set.
	Except []string
	// Only are the scopes to cover when All is not set.
	Only []string
}

// Empty reports whether the selection covers nothing, so the caller can
// skip the query entirely.
func (r RetentionScopes) Empty() bool { return !r.All && len(r.Only) == 0 }
