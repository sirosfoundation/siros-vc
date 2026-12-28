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
// configuration in force now. issuance is set when an issuance completed,
// and nil everywhere else - a write knows the document's validity but not
// whether it will ever be issued.
//
// The earliest deadline wins, which is what makes "on_issuance+7D,
// on_expiry+30D" mean a week after collection OR a month after it stops
// being issuable, whichever comes first.
// Issuance is what a completed issuance tells retention.
//
// Horizon is the last moment the authorization context the issuance came
// from can still produce a credential. It is the floor under an
// on_issuance deadline, because that context stays usable after the first
// credential response: a batch returns several credentials against one
// authorization, and the refresh-token path re-issues against the same
// context. Issue #152 asks for the deadline to run from the context being
// consumed rather than from the first response; holding the deadline to
// the horizon is that requirement expressed as a floor, which keeps the
// issue's other rule - a re-issuance stamps a later deadline, last one
// wins - instead of trading it away.
//
// A zero Horizon is no floor, for a caller that has no context to speak
// of.
type Issuance struct {
	At      time.Time
	Horizon time.Time
}

// scopeHasIssuanceRule reports whether a scope's retention carries an
// on_issuance rule, which is the whole of what a completed issuance can
// answer.
//
// It reads the configuration and nothing else, so MarkIssued can ask
// before it reads the document. Under the default - on_expiry, and under
// indefinite - the answer is no, and every successful credential response
// would otherwise load the full document and its identity mappings only
// for deletionDeadline to reach the same conclusion from the scope it was
// given at the start. The read is on the issuance path, so it is paid per
// credential.
//
// deletionDeadline makes the same decision for itself; this is that
// condition asked early, not a second copy of the policy.
func scopeHasIssuanceRule(cfg *model.Cfg, scope string) (bool, error) {
	// nil APIGW is no retention configuration at all, for the reason
	// deletionDeadline gives.
	if cfg == nil || cfg.APIGW == nil {
		return false, nil
	}
	retention, err := cfg.APIGW.DataSources.Datastore.RetentionForScope(scope)
	if err != nil {
		return false, err
	}
	if retention.Indefinite() {
		return false, nil
	}
	_, ok := retention.RuleFor(model.RetentionOnIssuance)
	return ok, nil
}

func deletionDeadline(cfg *model.Cfg, meta *model.MetaData, issuance *Issuance) (*time.Time, error) {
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
	// An issuance answers an on_issuance rule and nothing else. Without
	// one there is no reason for a credential response to touch the
	// document at all, and letting it recompute the on_expiry deadline
	// would quietly rewrite a stamp the backfill deliberately preserves:
	// a scope edited from "on_expiry+30D" to "on_expiry" would have had
	// its documents pulled forward by thirty days one credential
	// response at a time, while documents nobody issued kept the
	// deadline they were given. This is what MarkIssued's "does nothing
	// when the scope's retention has no on_issuance rule" means.
	if _, ok := retention.RuleFor(model.RetentionOnIssuance); issuance != nil && !ok {
		return nil, nil
	}

	var earliest *time.Time
	consider := func(deadline time.Time) {
		if earliest == nil || deadline.Before(*earliest) {
			earliest = &deadline
		}
	}

	// An on_expiry rule says nothing about a document with no expiry, and
	// most documents have none. Those are kept, which is the same answer
	// they got before any of this existed.
	if rule, ok := retention.RuleFor(model.RetentionOnExpiry); ok && meta.ValidNotAfter != nil {
		consider(rule.DeadlineFrom(meta.ValidNotAfter.UTC()))
	}
	if rule, ok := retention.RuleFor(model.RetentionOnIssuance); ok && issuance != nil {
		deadline := rule.DeadlineFrom(issuance.At.UTC())
		// The floor, not a second rule: a bare on_issuance deletes as
		// soon as the issuance completes, and the authorization context
		// is still good for the rest of a batch and for a refresh. An
		// on_expiry rule may still pull the answer back in front of the
		// horizon - a document that reached its valid_not_after is
		// refused for issuance anyway, so there is nothing left for the
		// context to produce from it.
		if deadline.Before(issuance.Horizon) {
			deadline = issuance.Horizon.UTC()
		}
		consider(deadline)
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
//
// The issuance stamp goes with the deadline, and is cleared here rather
// than in each store's statement. issued_at exists only to say that the
// deadline beside it is a promise made to an authorization context, so a
// stamp that outlives the deadline it ordered describes nothing - and
// MarkIssued reads it as one, refusing to shorten a deadline the stamp
// says was already issued. The two stores wrote the field differently: the
// SQL replacement set issued_at = NULL in its own UPDATE, while the Mongo
// one serialises meta wholesale, so a caller that passed a document it had
// just fetched carried the old stamp into the replacement on one backend
// and not the other. Clearing it alongside the deadline is one answer for
// both, and leaves the SQL statement's explicit NULL saying the same thing
// twice rather than disagreeing.
func stampDeletionDeadline(cfg *model.Cfg, doc *model.CompleteDocument) error {
	if doc == nil || doc.Meta == nil {
		return nil
	}
	deadline, err := deletionDeadline(cfg, doc.Meta, nil)
	if err != nil {
		return err
	}
	doc.Meta.DeleteAfter = deadline
	doc.Meta.IssuedAt = nil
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
