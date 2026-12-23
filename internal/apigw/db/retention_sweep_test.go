package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/testsupport"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
)

// The sweep has to run at least as often as the shortest deadline anyone
// configured, or a rule written in minutes waits out the default hour.
func TestTheSweepIntervalFollowsTheShortestConfiguredRule(t *testing.T) {
	tts := []struct {
		name      string
		retention string
		scopes    map[string]model.DatastoreScope
		want      time.Duration
	}{
		{
			name:      "nothing configured",
			retention: "",
			want:      defaultRetentionSweepInterval,
		},
		{
			name:      "indefinite",
			retention: "indefinite",
			want:      defaultRetentionSweepInterval,
		},
		{
			name:      "an offset longer than the default does not slow it down",
			retention: "on_expiry+30D",
			want:      defaultRetentionSweepInterval,
		},
		{
			name:      "an offset shorter than the default speeds it up",
			retention: "on_expiry+5m",
			want:      5 * time.Minute,
		},
		{
			name:      "a scope's own rule counts too",
			retention: "on_expiry+30D",
			scopes:    map[string]model.DatastoreScope{"pid": {Retention: "on_issuance+2m"}},
			want:      2 * time.Minute,
		},
		{
			name:      "the floor stops a one-minute rule becoming a busy loop",
			retention: "on_expiry+1m",
			want:      time.Minute,
		},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			s := &Service{cfg: &model.Cfg{APIGW: &model.APIGW{DataSources: model.DataSources{
				Datastore: model.DatastoreConfig{Retention: tt.retention, Scopes: tt.scopes},
			}}}}
			assert.InDelta(t, tt.want.Seconds(), s.retentionSweepInterval().Seconds(), 1)
		})
	}
}

// The issuer and registry share this package's Service and have no APIGW
// configuration at all.
func TestTheSweepIntervalSurvivesAConfigWithNoAPIGW(t *testing.T) {
	assert.Equal(t, defaultRetentionSweepInterval, (&Service{}).retentionSweepInterval())
	assert.Equal(t, defaultRetentionSweepInterval, (&Service{cfg: &model.Cfg{}}).retentionSweepInterval())
}

// A bare anchor is a zero offset - delete AT the event. That is the shape
// of the DEFAULT retention ("on_expiry") and of fire-and-forget
// ("on_issuance"), so excluding zero from the shortest-rule calculation
// left exactly the commonest deployments waiting an hour for a deadline
// that had already arrived.
func TestABareAnchorSweepsAtTheFloorNotTheFallback(t *testing.T) {
	for _, expr := range []string{"on_expiry", "on_issuance", "on_issuance, on_expiry"} {
		t.Run(expr, func(t *testing.T) {
			svc := &Service{cfg: retentionCfg(expr)}
			assert.Equal(t, minRetentionSweepInterval, svc.retentionSweepInterval(),
				"a rule that is due the moment its anchor passes must sweep at the floor")
		})
	}
}

// fakeSweeper counts sweeps and reports a full batch until its budget runs
// out, which is how a real backlog behaves.
type fakeSweeper struct {
	DatastoreStore
	remaining int64
	calls     int
}

func (f *fakeSweeper) SweepExpired(context.Context, time.Time) (int64, error) {
	f.calls++
	if f.remaining >= retentionSweepBatch {
		f.remaining -= retentionSweepBatch
		return retentionSweepBatch, nil
	}
	n := f.remaining
	f.remaining = 0
	return n, nil
}

// The batch bounds how long one DELETE holds locks, not how much is due.
// One batch per tick caps a replica at retentionSweepBatch deletions per
// interval, so a deployment retiring more than that per interval could
// never catch up and the backlog would grow without limit.
func TestOneTickDrainsTheBacklogRatherThanOneBatch(t *testing.T) {
	sweeper := &fakeSweeper{remaining: retentionSweepBatch*3 + 7}
	svc := &Service{cfg: retentionCfg("on_expiry"), log: testsupport.TestLogger(t), DatastoreColl: sweeper}

	svc.sweepOnce(t.Context())

	assert.Equal(t, 4, sweeper.calls, "three full batches then a short one that ends the pass")
	assert.Zero(t, sweeper.remaining, "the backlog is drained within the tick")
}

// Draining must still be bounded, or a sweep could run into the next tick.
func TestDrainingStopsAtThePassLimit(t *testing.T) {
	sweeper := &fakeSweeper{remaining: retentionSweepBatch * (maxRetentionSweepPasses + 5)}
	svc := &Service{cfg: retentionCfg("on_expiry"), log: testsupport.TestLogger(t), DatastoreColl: sweeper}

	svc.sweepOnce(t.Context())

	assert.Equal(t, maxRetentionSweepPasses, sweeper.calls)
	assert.Positive(t, sweeper.remaining, "what is left waits for the next tick")
}

// A sweep that fails stops the pass instead of spinning on the same error.
func TestASweepErrorEndsThePass(t *testing.T) {
	failing := &failingSweeper{}
	svc := &Service{cfg: retentionCfg("on_expiry"), log: testsupport.TestLogger(t), DatastoreColl: failing}

	svc.sweepOnce(t.Context())

	assert.Equal(t, 1, failing.calls)
}

type failingSweeper struct {
	DatastoreStore
	calls int
}

func (f *failingSweeper) SweepExpired(context.Context, time.Time) (int64, error) {
	f.calls++
	return 0, errors.New("sweep failed")
}
