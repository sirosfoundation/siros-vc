package db

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/testsupport"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// fakeBackfiller plays a scripted sequence of backfill passes, and records
// what the sweep asked for. It is touched from the sweep's goroutine, so
// every field is read and written under the mutex.
type fakeBackfiller struct {
	DatastoreStore

	mu sync.Mutex
	// selected is what each pass reports having selected; the last value
	// repeats once the script runs out.
	selected []int64
	// stamped is what each pass reports having written. A pass can select
	// a full batch and stamp none of it, which is what happens when
	// another replica got there first.
	stamped []int64
	// failFirst makes the first pass return an error.
	failFirst bool

	calls  int
	sweeps int
	scopes RetentionScopes
}

func (f *fakeBackfiller) BackfillDeadlines(_ context.Context, scopes RetentionScopes, _ int64) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopes = scopes
	f.calls++
	if f.failFirst && f.calls == 1 {
		return 0, 0, errors.New("backfill failed")
	}
	return f.at(f.stamped), f.at(f.selected), nil
}

// at reads the entry for this pass, repeating the last one for ever after.
func (f *fakeBackfiller) at(script []int64) int64 {
	if len(script) == 0 {
		return 0
	}
	i := f.calls - 1
	if f.failFirst {
		i--
	}
	if i >= len(script) {
		i = len(script) - 1
	}
	if i < 0 {
		i = 0
	}
	return script[i]
}

func (f *fakeBackfiller) SweepExpired(context.Context, time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweeps++
	return 0, nil
}

func (f *fakeBackfiller) counts() (calls, sweeps int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.sweeps
}

func backfillService(t *testing.T, retention string, store DatastoreStore) *Service {
	t.Helper()
	return &Service{cfg: retentionCfg(retention), log: testsupport.TestLogger(t), DatastoreColl: store}
}

// A datastore larger than one batch is worked through in passes until a
// short one says there is no more.
func TestTheBackfillRunsUntilABatchComesBackShort(t *testing.T) {
	store := &fakeBackfiller{selected: []int64{retentionSweepBatch, retentionSweepBatch, 3}}
	svc := backfillService(t, "on_expiry", store)

	assert.True(t, svc.backfillDeadlines(t.Context()), "a short batch means there is nothing left")

	calls, _ := store.counts()
	assert.Equal(t, 3, calls)
}

// Exhaustion follows from the rows SELECTED, not from the updates that
// succeeded. Two replicas starting together select the same documents and
// each wins about half the conditional updates; reading a short count of
// successful writes as "drained" would stop both with work outstanding.
func TestTheBackfillFollowsSelectedRowsNotSuccessfulUpdates(t *testing.T) {
	store := &fakeBackfiller{
		selected: []int64{retentionSweepBatch, 2},
		stamped:  []int64{0, 2},
	}
	svc := backfillService(t, "on_expiry", store)

	assert.True(t, svc.backfillDeadlines(t.Context()))

	calls, _ := store.counts()
	assert.Equal(t, 2, calls,
		"a full selection that another replica stamped is not the end of the backlog")
}

// The pass limit bounds a startup backfill, so a datastore bigger than it
// is left unfinished rather than held at startup for ever.
func TestTheBackfillStopsAtItsPassLimit(t *testing.T) {
	store := &fakeBackfiller{selected: []int64{retentionSweepBatch}}
	svc := backfillService(t, "on_expiry", store)

	assert.False(t, svc.backfillDeadlines(t.Context()), "there is still work outstanding")

	calls, _ := store.counts()
	assert.Equal(t, maxRetentionBackfillPasses, calls)
}

func TestABackfillErrorLeavesItUnfinished(t *testing.T) {
	store := &fakeBackfiller{failFirst: true, selected: []int64{0}}
	svc := backfillService(t, "on_expiry", store)

	assert.False(t, svc.backfillDeadlines(t.Context()))

	calls, _ := store.counts()
	assert.Equal(t, 1, calls, "it stops rather than spinning on the same error")
}

// Nothing to select, nothing to ask the datastore.
func TestABackfillWithNoCoveredScopeAsksTheDatastoreNothing(t *testing.T) {
	store := &fakeBackfiller{}
	svc := backfillService(t, "on_issuance+7D", store)

	assert.True(t, svc.backfillDeadlines(t.Context()))

	calls, _ := store.counts()
	assert.Zero(t, calls, "on_issuance has nothing to reconstruct from")
}

// A backfill that did not finish has to be picked up again. The ordinary
// sweep reads delete_after and nothing else, so a document the backfill
// never reached is invisible to it for the rest of the process's life.
func TestAnUnfinishedBackfillIsRetriedOnTheNextTick(t *testing.T) {
	store := &fakeBackfiller{failFirst: true, selected: []int64{0}}
	svc := backfillService(t, "on_expiry", store)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		svc.runRetentionSweep(ctx, time.Millisecond)
		close(done)
	}()

	require.Eventually(t, func() bool {
		calls, sweeps := store.counts()
		return calls >= 2 && sweeps >= 1
	}, 5*time.Second, time.Millisecond, "the failed backfill must be retried on a later tick")

	// And once it completes it is not started again.
	calls, _ := store.counts()
	time.Sleep(20 * time.Millisecond)
	after, _ := store.counts()
	assert.Equal(t, calls, after, "a finished backfill is not repeated every tick")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep loop did not stop when its context was cancelled")
	}
}

// The loop is started in the background and left running; the only thing
// that ends it is the context.
func TestStartRetentionSweepRunsUntilTheContextIsDone(t *testing.T) {
	store := &fakeBackfiller{selected: []int64{0}}
	svc := backfillService(t, "on_expiry", store)

	ctx, cancel := context.WithCancel(t.Context())
	svc.StartRetentionSweep(ctx)

	require.Eventually(t, func() bool {
		calls, _ := store.counts()
		return calls >= 1
	}, 5*time.Second, time.Millisecond, "the backfill runs without waiting for the first tick")
	cancel()
}

// Which scopes a backfill covers follows the datastore default, because
// that is what an unconfigured scope resolves to - and a datastore holds
// documents under scopes the configuration no longer names.
func TestTheBackfillSelectsScopesFromTheDefaultOutwards(t *testing.T) {
	tts := []struct {
		name      string
		retention string
		scopes    map[string]model.DatastoreScope
		want      RetentionScopes
	}{
		{
			name:      "the default carries the rule, so every scope is covered",
			retention: "on_expiry",
			want:      RetentionScopes{All: true},
		},
		{
			name:      "an override without the rule is the exception",
			retention: "on_expiry",
			scopes: map[string]model.DatastoreScope{
				"pid":     {Retention: "indefinite"},
				"ehic":    {Retention: "on_issuance+7D"},
				"diploma": {Retention: "on_expiry+30D"},
				"pda1":    {},
			},
			want: RetentionScopes{All: true, Except: []string{"ehic", "pid"}},
		},
		{
			name:      "the default carries no rule, so only the overrides that do are covered",
			retention: "on_issuance+7D",
			scopes: map[string]model.DatastoreScope{
				"pid":  {Retention: "on_expiry"},
				"ehic": {},
			},
			want: RetentionScopes{Only: []string{"pid"}},
		},
		{
			name:      "indefinite covers nothing",
			retention: "indefinite",
			want:      RetentionScopes{},
		},
		{
			name:      "an unparsable override is not covered",
			retention: "on_expiry",
			scopes:    map[string]model.DatastoreScope{"pid": {Retention: "on_expiry+1X"}},
			want:      RetentionScopes{All: true, Except: []string{"pid"}},
		},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			s := &Service{cfg: &model.Cfg{APIGW: &model.APIGW{DataSources: model.DataSources{
				Datastore: model.DatastoreConfig{Retention: tt.retention, Scopes: tt.scopes},
			}}}}
			assert.Equal(t, tt.want, s.backfillScopes())
		})
	}
}

// The issuer and registry share this package's Service and configure no
// datastore at all.
func TestTheBackfillSelectsNothingWithoutAnAPIGWConfig(t *testing.T) {
	assert.True(t, (&Service{}).backfillScopes().Empty())
	assert.True(t, (&Service{cfg: &model.Cfg{}}).backfillScopes().Empty())
}
