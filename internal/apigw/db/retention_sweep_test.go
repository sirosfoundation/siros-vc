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

func (f *fakeSweeper) SweepExpired(context.Context, time.Time, RetentionScopes) (int64, int64, error) {
	f.calls++
	if f.remaining >= retentionSweepBatch {
		f.remaining -= retentionSweepBatch
		return retentionSweepBatch, retentionSweepBatch, nil
	}
	n := f.remaining
	f.remaining = 0
	return n, n, nil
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

// sharedSweeper plays a replica sweeping alongside another: each pass
// selects a full batch and the other replica gets half of them, so the
// count of deletions is always short while the backlog is not.
type sharedSweeper struct {
	DatastoreStore
	remaining int64
	calls     int
}

func (f *sharedSweeper) SweepExpired(context.Context, time.Time, RetentionScopes) (int64, int64, error) {
	f.calls++
	selected := min(f.remaining, retentionSweepBatch)
	f.remaining -= selected
	return selected / 2, selected, nil
}

// Exhaustion follows the SELECTION, not the deletions. Two replicas
// sweeping at once select the same due documents and delete roughly half
// each; reading a short deletion count as a drained backlog stops both
// with the rest still due, and the drain is then worth no more than one
// batch a tick - the bound it exists to remove.
func TestDrainingFollowsTheSelectionNotTheDeletions(t *testing.T) {
	sweeper := &sharedSweeper{remaining: retentionSweepBatch*3 + 7}
	svc := &Service{cfg: retentionCfg("on_expiry"), log: testsupport.TestLogger(t), DatastoreColl: sweeper}

	svc.sweepOnce(t.Context())

	assert.Equal(t, 4, sweeper.calls, "three full selections then a short one that ends the pass")
	assert.Zero(t, sweeper.remaining, "the backlog is drained even though every pass deleted half of it")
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

func (f *failingSweeper) SweepExpired(context.Context, time.Time, RetentionScopes) (int64, int64, error) {
	f.calls++
	return 0, 0, errors.New("sweep failed")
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

func (f *fakeBackfiller) SweepExpired(context.Context, time.Time, RetentionScopes) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweeps++
	return 0, 0, nil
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
		svc.runRetentionSweep(ctx, time.Millisecond, time.Hour)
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

// A finished reconcile pass is re-armed, not latched for the life of the
// process.
//
// During a rolling upgrade the replicas still running the previous
// version save documents with no deadline, and a pass that finished
// before the last of them stopped would never see those: the sweep reads
// delete_after and nothing else, so they would be kept until some replica
// happened to restart.
func TestAFinishedBackfillComesRoundAgain(t *testing.T) {
	store := &fakeBackfiller{selected: []int64{0}}
	svc := backfillService(t, "on_expiry", store)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The reconcile interval is longer than the tick, so this is the
	// re-arm and not merely every tick running a pass.
	go svc.runRetentionSweep(ctx, time.Millisecond, 20*time.Millisecond)

	require.Eventually(t, func() bool {
		calls, _ := store.counts()
		return calls >= 3
	}, 5*time.Second, time.Millisecond,
		"a backfill that finished at startup must be run again after the reconcile interval")
}

// The same for the pass that withdraws deadlines from scopes kept
// indefinitely: a scope moved to "indefinite" after the startup pass
// finished would otherwise keep its stamped deadlines until a restart.
func TestAFinishedReconcileComesRoundAgain(t *testing.T) {
	store := &fakeClearer{selected: []int64{0}}
	svc := backfillService(t, "indefinite", store)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go svc.runRetentionSweep(ctx, time.Millisecond, 20*time.Millisecond)

	require.Eventually(t, func() bool {
		calls, _ := store.counts()
		return calls >= 3
	}, 5*time.Second, time.Millisecond,
		"a reconcile pass that finished at startup must be run again after the reconcile interval")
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

// fakeClearer scripts the reconcile pass the way fakeBackfiller scripts
// the backfill, and records the selection it was handed.
type fakeClearer struct {
	DatastoreStore

	mu sync.Mutex
	// selected is what each pass reports having selected; the last value
	// repeats once the script runs out.
	selected []int64
	// failFirst makes the first pass return an error.
	failFirst bool

	calls  int
	sweeps int
	scopes RetentionScopes
	swept  RetentionScopes
}

func (f *fakeClearer) ClearDeadlines(_ context.Context, scopes RetentionScopes, _ int64) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scopes = scopes
	f.calls++
	if f.failFirst && f.calls == 1 {
		return 0, 0, errors.New("clear failed")
	}
	i := f.calls - 1
	if f.failFirst {
		i--
	}
	if len(f.selected) == 0 {
		return 0, 0, nil
	}
	if i >= len(f.selected) {
		i = len(f.selected) - 1
	}
	if i < 0 {
		i = 0
	}
	return f.selected[i], f.selected[i], nil
}

func (f *fakeClearer) BackfillDeadlines(context.Context, RetentionScopes, int64) (int64, int64, error) {
	return 0, 0, nil
}

func (f *fakeClearer) SweepExpired(_ context.Context, _ time.Time, scopes RetentionScopes) (int64, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweeps++
	f.swept = scopes
	return 0, 0, nil
}

func (f *fakeClearer) counts() (calls, sweeps int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.sweeps
}

// A scope moved to "indefinite" still holds documents stamped while it had
// a rule, and the reconcile pass works through them in batches.
func TestTheReconcilePassRunsUntilABatchComesBackShort(t *testing.T) {
	store := &fakeClearer{selected: []int64{retentionSweepBatch, retentionSweepBatch, 3}}
	s := backfillService(t, "indefinite", store)

	require.True(t, s.clearIndefiniteDeadlines(t.Context()), "a short batch ends it")
	calls, _ := store.counts()
	assert.Equal(t, 3, calls)
}

func TestAReconcileErrorLeavesItUnfinished(t *testing.T) {
	store := &fakeClearer{failFirst: true, selected: []int64{1}}
	s := backfillService(t, "indefinite", store)

	assert.False(t, s.clearIndefiniteDeadlines(t.Context()),
		"a pass that failed has not reached the end of the deadlines")
}

func TestAnUnfinishedReconcileIsRetriedOnTheNextTick(t *testing.T) {
	store := &fakeClearer{failFirst: true, selected: []int64{1}}
	s := backfillService(t, "indefinite", store)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go s.runRetentionSweep(ctx, time.Millisecond, time.Hour)

	require.Eventually(t, func() bool {
		calls, _ := store.counts()
		return calls >= 2
	}, 2*time.Second, 5*time.Millisecond,
		"the reconcile pass that failed at startup must be retried on a later tick")
}

// A scope with a rule has nothing to withdraw, so the datastore is never
// asked.
func TestAReconcileWithNoIndefiniteScopeAsksTheDatastoreNothing(t *testing.T) {
	store := &fakeClearer{selected: []int64{1}}
	s := backfillService(t, "on_expiry+30D", store)

	require.True(t, s.clearIndefiniteDeadlines(t.Context()))
	calls, _ := store.counts()
	assert.Zero(t, calls, "every scope carries a rule; there is no deadline to withdraw")
}

// The sweep must never be handed an empty selection as "everything".
func TestTheSweepIsGivenOnlyTheScopesThatCarryARule(t *testing.T) {
	store := &fakeClearer{}
	s := backfillService(t, "on_expiry", store)
	s.cfg.APIGW.DataSources.Datastore.Scopes = map[string]model.DatastoreScope{
		"kept": {Retention: "indefinite"},
	}

	s.sweepOnce(t.Context())

	store.mu.Lock()
	defer store.mu.Unlock()
	assert.True(t, store.swept.All, "the default carries a rule, so the sweep reaches every scope")
	assert.Equal(t, []string{"kept"}, store.swept.Except,
		"a scope kept indefinitely is excluded from the sweep itself")
}

// Nothing configured must not read as "sweep everything stamped".
func TestTheSweepDoesNothingWhenNoScopeCarriesARule(t *testing.T) {
	store := &fakeClearer{}
	s := backfillService(t, "indefinite", store)

	s.sweepOnce(t.Context())

	_, sweeps := store.counts()
	assert.Zero(t, sweeps, "an all-indefinite deployment never calls the sweep")
}

func TestTheScopeSelectorsSplitTheConfigurationBothWays(t *testing.T) {
	tests := []struct {
		name        string
		defaultRule string
		scopes      map[string]model.DatastoreScope
		indefinite  RetentionScopes
		sweepable   RetentionScopes
	}{
		{
			name:        "an indefinite default with one timed override",
			defaultRule: "indefinite",
			scopes:      map[string]model.DatastoreScope{"ehic": {Retention: "on_expiry+30D"}},
			indefinite:  RetentionScopes{All: true, Except: []string{"ehic"}},
			sweepable:   RetentionScopes{Only: []string{"ehic"}},
		},
		{
			name:        "a timed default with one indefinite override",
			defaultRule: "on_expiry",
			scopes:      map[string]model.DatastoreScope{"pid": {Retention: "indefinite"}},
			indefinite:  RetentionScopes{Only: []string{"pid"}},
			sweepable:   RetentionScopes{All: true, Except: []string{"pid"}},
		},
		{
			name:        "a timed default and no override",
			defaultRule: "on_expiry",
			indefinite:  RetentionScopes{Only: nil},
			sweepable:   RetentionScopes{All: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := backfillService(t, tt.defaultRule, &fakeClearer{})
			s.cfg.APIGW.DataSources.Datastore.Scopes = tt.scopes

			assert.Equal(t, tt.indefinite, s.indefiniteScopes())
			assert.Equal(t, tt.sweepable, s.sweepableScopes())
		})
	}
}

// A retention that does not parse is not a licence to delete.
func TestAnUnreadableRetentionIsNeitherSweptNorCleared(t *testing.T) {
	s := backfillService(t, "on_expiry", &fakeClearer{})
	s.cfg.APIGW.DataSources.Datastore.Scopes = map[string]model.DatastoreScope{
		"broken": {Retention: "on_expiry+1X"},
	}

	assert.Equal(t, []string{"broken"}, s.sweepableScopes().Except,
		"a scope whose retention cannot be read is excluded from the sweep")
	// The default carries a rule, so the indefinite selection is an
	// include-list - and the unreadable scope is not on it.
	assert.NotContains(t, s.indefiniteScopes().Only, "broken",
		"and it is not treated as indefinite either")
	assert.True(t, s.indefiniteScopes().Empty(), "nothing is cleared on its behalf")
}
