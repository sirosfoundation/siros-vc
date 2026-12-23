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

// maxRetentionBackfillPasses bounds the one-off startup backfill.
const maxRetentionBackfillPasses = 1000

// StartRetentionSweep runs the datastore's retention sweep until ctx is
// done.
//
// MongoDB expires documents on its own through the TTL index, so there the
// sweep is a backstop that normally finds nothing. On SQL it is the whole
// mechanism.
//
// The interval follows the shortest offset any configured rule uses, so a
// deployment writing deadlines in minutes is not left waiting an hour for
// them, and one writing them in months is not swept at that rate for no
// reason.
func (s *Service) StartRetentionSweep(ctx context.Context) {
	interval := s.retentionSweepInterval()
	s.log.Info("retention sweep started", "interval", interval.String())

	go func() {
		// Documents already in the datastore carry no deadline: one is
		// stamped when a document is written or issued, and these were
		// written before retention was configured. Reaching them is the
		// point of turning retention on, so stamp them once at startup
		// rather than wait for a rewrite that may never come.
		s.backfillDeadlines(ctx)

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				s.log.Info("retention sweep stopped")
				return
			case <-ticker.C:
				s.sweepOnce(ctx)
			}
		}
	}()
}

// backfillDeadlines stamps the documents that predate the configured
// retention, in bounded passes, until there are none left.
//
// Only scopes with an on_expiry rule are offered: valid_not_after is on
// the document, while the time a past issuance happened was never
// recorded, so an on_issuance rule has nothing to reconstruct from. Every
// document the backfill selects therefore gets a deadline, which is what
// makes each pass finish strictly ahead of the last.
func (s *Service) backfillDeadlines(ctx context.Context) {
	scopes := s.scopesWithExpiryRule()
	if len(scopes) == 0 {
		return
	}
	var total int64
	for pass := 0; pass < maxRetentionBackfillPasses; pass++ {
		if ctx.Err() != nil {
			return
		}
		n, err := s.DatastoreColl.BackfillDeadlines(ctx, scopes, retentionSweepBatch)
		if err != nil {
			s.log.Error(err, "could not stamp deletion deadlines on documents that predate retention")
			return
		}
		total += n
		if n < retentionSweepBatch {
			break
		}
	}
	if total > 0 {
		s.log.Info("stamped deletion deadlines on documents that predate the configured retention",
			"count", total, "scopes", scopes)
	}
}

// scopesWithExpiryRule lists the scopes whose resolved retention carries
// an on_expiry rule, the default included.
func (s *Service) scopesWithExpiryRule() []string {
	if s.cfg == nil || s.cfg.APIGW == nil {
		return nil
	}
	datastore := s.cfg.APIGW.DataSources.Datastore

	var scopes []string
	for name := range datastore.Scopes {
		retention, err := datastore.RetentionForScope(name)
		if err != nil {
			continue
		}
		if _, ok := retention.RuleFor(model.RetentionOnExpiry); ok {
			scopes = append(scopes, name)
		}
	}
	sort.Strings(scopes)
	return scopes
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
	for pass := 0; pass < maxRetentionSweepPasses; pass++ {
		// A sweep that fails is logged and retried on the next tick.
		// There is nothing to escalate to: the deadline stays on the
		// row, so the work is not lost.
		n, err := s.DatastoreColl.SweepExpired(ctx, time.Now().UTC())
		if err != nil {
			s.log.Error(err, "retention sweep failed")
			return
		}
		// A short batch means the backlog is drained.
		if n < retentionSweepBatch {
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
