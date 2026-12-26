package db

import (
	"context"
	"sort"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/model"
)

// defaultRetentionSweepInterval is how often the sweep runs when no
// configured rule asks for anything faster.
const defaultRetentionSweepInterval = time.Hour

// minRetentionSweepInterval is the floor on the sweep interval. A rule
// written in minutes should not turn the sweeper into a busy loop.
const minRetentionSweepInterval = 10 * time.Second

// maxRetentionSweepPasses bounds one tick's work so a sweep cannot run
// into the next one.
const maxRetentionSweepPasses = 20

// maxRetentionBackfillPasses bounds one run of the backfill, and of the
// reconcile pass that withdraws deadlines from scopes now kept
// indefinitely.
const maxRetentionBackfillPasses = 1000

// retentionReconcileInterval is how long a finished reconcile pass stands
// before it is run again.
//
// A finished pass is re-armed rather than latched for the life of the
// process. During a rolling upgrade the replicas still running the
// previous version save documents with no deadline at all, and a pass
// that finished before the last of them stopped would never see them: the
// sweep reads delete_after and nothing else, so those documents would be
// kept until some replica happened to restart. Re-arming closes that
// window without one.
//
// An hour because that is also the sweep's own default interval: a
// deployment whose retention is written in months reconciles once an hour
// like everything else, and one written in minutes runs its sweep far
// more often than it reconciles. A run that finds nothing is one
// selecting query that returns no rows.
const retentionReconcileInterval = time.Hour

// StartRetentionSweep runs the datastore's retention sweep until ctx is
// done.
//
// Both backends depend on it. MongoDB could expire documents on its own
// through a TTL index, but a deletion the server performs is one the
// application never learns about, and an automatic deletion has to be
// accountable afterwards; so the sweep is the whole mechanism there too.
//
// The interval follows the shortest offset any configured rule uses, so a
// deployment writing deadlines in minutes is not left waiting an hour for
// them, and one writing them in months is not swept at that rate for no
// reason.
func (s *Service) StartRetentionSweep(ctx context.Context) {
	interval := s.retentionSweepInterval()
	s.log.Info("retention sweep started", "interval", interval.String())
	go s.runRetentionSweep(ctx, interval, retentionReconcileInterval)
}

// reconcileDue reports whether a reconcile pass should run on this tick.
// A pass that has not finished runs every tick until it does; a finished
// one stands for reconcileEvery and is then run again. The zero time is
// "never finished".
func reconcileDue(lastFinished, now time.Time, reconcileEvery time.Duration) bool {
	return lastFinished.IsZero() || now.Sub(lastFinished) >= reconcileEvery
}

// reconcileFinishedAt records the outcome of a pass as the time to hold
// it against: a finished one stands from now, an unfinished one is zeroed
// so the next tick retries it.
func reconcileFinishedAt(now time.Time, finished bool) time.Time {
	if finished {
		return now
	}
	return time.Time{}
}

// runRetentionSweep is the sweep loop itself, taking the intervals as
// arguments so a test can drive it without waiting one out.
func (s *Service) runRetentionSweep(ctx context.Context, interval, reconcileEvery time.Duration) {
	// Documents already in the datastore carry no deadline: one is
	// stamped when a document is written or issued, and these were
	// written before retention was configured. Reaching them is the
	// point of turning retention on, so stamp them once at startup
	// rather than wait for a rewrite that may never come.
	start := time.Now()
	backfilledAt := reconcileFinishedAt(start, s.backfillDeadlines(ctx))
	// The mirror of the backfill, and it runs before the first sweep for
	// the same reason: a deadline is stamped under the configuration in
	// force when the document was written or issued, so moving a scope to
	// "indefinite" leaves its documents carrying deadlines that say
	// otherwise.
	clearedAt := reconcileFinishedAt(start, s.clearIndefiniteDeadlines(ctx))

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.log.Info("retention sweep stopped")
			return
		case now := <-ticker.C:
			// A backfill that ran out of passes, or failed, left
			// documents without a deadline, and the ordinary sweep
			// cannot collect those - it reads delete_after and
			// nothing else. Carrying it over the ticks is what
			// makes a datastore larger than one startup's worth of
			// passes, or a backfill that met a transient error,
			// finish rather than wait for a restart.
			//
			// A finished one comes round again on
			// reconcileEvery, for the reason
			// retentionReconcileInterval gives.
			if reconcileDue(backfilledAt, now, reconcileEvery) {
				backfilledAt = reconcileFinishedAt(now, s.backfillDeadlines(ctx))
			}
			if reconcileDue(clearedAt, now, reconcileEvery) {
				clearedAt = reconcileFinishedAt(now, s.clearIndefiniteDeadlines(ctx))
			}
			s.sweepOnce(ctx)
		}
	}
}

// clearIndefiniteDeadlines withdraws the deadlines left on scopes whose
// retention is now indefinite, in bounded passes, and reports whether it
// got to the end of them.
//
// The sweep refuses those scopes anyway, so an unfinished pass does not
// delete anything it should not. What it leaves behind is a stored
// deadline computed under a policy that no longer applies, which would
// start being acted on again the moment the scope is given any rule.
func (s *Service) clearIndefiniteDeadlines(ctx context.Context) bool {
	scopes := s.indefiniteScopes()
	if scopes.Empty() {
		return true
	}
	var total int64
	done := false
	for pass := 0; pass < maxRetentionBackfillPasses && !done; pass++ {
		if ctx.Err() != nil {
			return false
		}
		cleared, selected, err := s.DatastoreColl.ClearDeadlines(ctx, scopes, retentionSweepBatch)
		if err != nil {
			s.log.Error(err, "could not withdraw deletion deadlines from scopes kept indefinitely")
			s.logCleared(total, scopes)
			return false
		}
		total += cleared
		// Selected, not cleared, for the reason backfillDeadlines
		// gives: another replica can clear a document this pass picked
		// up, and counting only our own successful updates would stop
		// both replicas short.
		done = selected < retentionSweepBatch
	}
	s.logCleared(total, scopes)
	return done
}

// logCleared reports what a reconcile pass withdrew, and says nothing when
// it withdrew nothing.
func (s *Service) logCleared(total int64, scopes RetentionScopes) {
	if total == 0 {
		return
	}
	s.log.Info("withdrew deletion deadlines from documents in scopes kept indefinitely",
		"count", total, "all_scopes", scopes.All, "except", scopes.Except, "only", scopes.Only)
}

// backfillDeadlines stamps the documents that predate the configured
// retention, in bounded passes, and reports whether it got to the end of
// them.
//
// Only scopes with an on_expiry rule are selected: valid_not_after is on
// the document, while the time a past issuance happened was never
// recorded, so an on_issuance rule has nothing to reconstruct from. Every
// document the backfill selects therefore gets a deadline, which is what
// makes each pass finish strictly ahead of the last.
func (s *Service) backfillDeadlines(ctx context.Context) bool {
	scopes := s.backfillScopes()
	if scopes.Empty() {
		return true
	}
	var total int64
	done := false
	for pass := 0; pass < maxRetentionBackfillPasses && !done; pass++ {
		if ctx.Err() != nil {
			return false
		}
		stamped, selected, err := s.DatastoreColl.BackfillDeadlines(ctx, scopes, retentionSweepBatch)
		if err != nil {
			s.log.Error(err, "could not stamp deletion deadlines on documents that predate retention")
			s.logBackfilled(total, scopes)
			return false
		}
		total += stamped
		// Selected, not stamped: a document this pass picked up can be
		// stamped by another replica first, and two replicas starting
		// together would otherwise each see a short count of their own
		// successful updates and stop with work still outstanding.
		done = selected < retentionSweepBatch
	}
	s.logBackfilled(total, scopes)
	return done
}

// logBackfilled reports what a backfill reached, and says nothing when it
// reached nothing.
func (s *Service) logBackfilled(total int64, scopes RetentionScopes) {
	if total == 0 {
		return
	}
	s.log.Info("stamped deletion deadlines on documents that predate the configured retention",
		"count", total, "all_scopes", scopes.All, "except", scopes.Except, "only", scopes.Only)
}

// backfillScopes selects the scopes whose resolved retention carries an
// on_expiry rule.
//
// The datastore default decides the shape. When the default carries the
// rule it reaches every scope the datastore holds, named in the
// configuration or not, so the selection is "all of them except the
// overrides that do not carry it"; an include-list built from the
// configured scopes alone would silently miss every document whose scope
// was removed from the configuration, or never added to it.
func (s *Service) backfillScopes() RetentionScopes {
	return s.scopesMatching(func(r model.Retention) bool {
		_, ok := r.RuleFor(model.RetentionOnExpiry)
		return ok
	})
}

// indefiniteScopes selects the scopes whose resolved retention keeps
// documents until an administrator deletes them.
func (s *Service) indefiniteScopes() RetentionScopes {
	return s.scopesMatching(model.Retention.Indefinite)
}

// sweepableScopes selects the scopes the sweep may delete from: those
// whose resolved retention carries a rule.
//
// The sweep reads delete_after and nothing else, so without this a
// document keeps a deadline stamped before its scope was moved to
// "indefinite" and is deleted under a policy the operator has withdrawn.
// clearIndefiniteDeadlines takes those deadlines off, but it is a
// background pass that can be cut short by its pass limit or an error,
// and "keep this indefinitely" is not a promise to leave resting on one.
func (s *Service) sweepableScopes() RetentionScopes {
	return s.scopesMatching(func(r model.Retention) bool { return !r.Indefinite() })
}

// scopesMatching renders the scopes whose resolved retention satisfies
// want as a selection the backends can filter on.
//
// The datastore default decides the shape. When the default satisfies
// want it reaches every scope the datastore holds, named in the
// configuration or not, so the selection is "all of them except the
// overrides that do not"; an include-list built from the configured
// scopes alone would silently miss every document whose scope was removed
// from the configuration, or never added to it.
//
// A retention that does not parse satisfies nothing. It cannot be read,
// so it is not a licence to act: such a scope is neither backfilled,
// cleared, nor swept.
func (s *Service) scopesMatching(want func(model.Retention) bool) RetentionScopes {
	if s.cfg == nil || s.cfg.APIGW == nil {
		return RetentionScopes{}
	}
	datastore := s.cfg.APIGW.DataSources.Datastore

	matches := func(r model.Retention, err error) bool {
		if err != nil {
			return false
		}
		return want(r)
	}

	if matches(datastore.RetentionDefault()) {
		var except []string
		for name := range datastore.Scopes {
			if !matches(datastore.RetentionForScope(name)) {
				except = append(except, name)
			}
		}
		sort.Strings(except)
		return RetentionScopes{All: true, Except: except}
	}

	var only []string
	for name := range datastore.Scopes {
		if matches(datastore.RetentionForScope(name)) {
			only = append(only, name)
		}
	}
	sort.Strings(only)
	return RetentionScopes{Only: only}
}

// sweepOnce works the backlog off until it is drained or the pass limit
// is reached.
//
// One batch a tick is not enough: the batch bounds how long a single
// DELETE holds locks, not how much is due. A deployment retiring more
// documents an hour than one batch holds would never catch up, and the
// backlog would grow without limit. Draining here keeps the per-statement
// bound and removes the per-interval one.
//
// The pass limit stops a sweep from running until the next tick overlaps
// it; whatever is left is picked up then.
func (s *Service) sweepOnce(ctx context.Context) {
	scopes := s.sweepableScopes()
	if scopes.Empty() {
		return
	}
	for pass := 0; pass < maxRetentionSweepPasses; pass++ {
		// A sweep that fails is logged and retried on the next tick.
		// There is nothing to escalate to: the deadline stays on the
		// row, so the work is not lost.
		_, selected, err := s.DatastoreColl.SweepExpired(ctx, time.Now().UTC(), scopes)
		if err != nil {
			s.log.Error(err, "retention sweep failed")
			return
		}
		// A short SELECTION means the backlog is drained - not a short
		// count of deletions. Two replicas sweeping at once select the
		// same due documents and delete roughly half each, so both
		// would read their own half as a drained backlog and stop with
		// the rest still due; the drain would then be worth no more
		// than one batch a tick, which is the bound it exists to
		// remove. The same distinction BackfillDeadlines makes.
		if selected < retentionSweepBatch {
			return
		}
		if ctx.Err() != nil {
			return
		}
	}
	s.log.Info("retention sweep hit its pass limit; the rest follows on the next tick",
		"passes", maxRetentionSweepPasses, "batch", retentionSweepBatch)
}

// retentionSweepInterval is the shortest offset any configured rule uses,
// clamped into [minRetentionSweepInterval, defaultRetentionSweepInterval].
func (s *Service) retentionSweepInterval() time.Duration {
	if s.cfg == nil || s.cfg.APIGW == nil {
		return defaultRetentionSweepInterval
	}
	datastore := s.cfg.APIGW.DataSources.Datastore

	shortest := defaultRetentionSweepInterval
	consider := func(expr string) {
		if expr == "" {
			return
		}
		retention, err := model.ParseRetention(expr)
		if err != nil {
			return
		}
		for _, rule := range retention.Rules {
			// Measured from a fixed instant, so the comparison is
			// between durations rather than between calendar offsets:
			// a rule in months is longer than the default whatever
			// month it is applied in.
			now := time.Now().UTC()
			// Zero counts. A bare anchor - "on_expiry", the
			// default, or a fire-and-forget "on_issuance" - means
			// delete AT the event, and excluding it left exactly
			// those deployments on the hour-long fallback.
			if d := rule.DeadlineFrom(now).Sub(now); d >= 0 && d < shortest {
				shortest = d
			}
		}
	}
	consider(datastore.Retention)
	for _, scope := range datastore.Scopes {
		consider(scope.Retention)
	}
	return max(shortest, minRetentionSweepInterval)
}
