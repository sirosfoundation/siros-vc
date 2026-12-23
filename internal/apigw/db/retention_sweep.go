package db

import (
	"context"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/model"
)

// defaultRetentionSweepInterval is how often the sweep runs when no
// configured rule asks for anything faster.
const defaultRetentionSweepInterval = time.Hour

// minRetentionSweepInterval is the floor on the sweep interval. A rule
// written in minutes should not turn the sweeper into a busy loop.
const minRetentionSweepInterval = 10 * time.Second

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
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				s.log.Info("retention sweep stopped")
				return
			case <-ticker.C:
				// A sweep that fails is logged and retried on the next
				// tick. There is nothing to escalate to: the deadline
				// stays on the row, so the work is not lost.
				if _, err := s.DatastoreColl.SweepExpired(ctx, time.Now().UTC()); err != nil {
					s.log.Error(err, "retention sweep failed")
				}
			}
		}
	}()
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
			if d := rule.DeadlineFrom(now).Sub(now); d > 0 && d < shortest {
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
