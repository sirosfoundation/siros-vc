package statusserviceclient

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/logger"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entryAt is a pool entry expiring at exp, with enough of a list URL for
// releaseUnusable to derive a list ID from.
func entryAt(index uint64, exp time.Time) Entry {
	return Entry{
		ListURL: "https://status.example/lists/list-a",
		ListID:  "list-a",
		Index:   index,
		Exp:     exp,
	}
}

// An expired entry still counts toward PoolSize until something removes
// it, and until now only take() did.
//
// So after an idle spell every entry in the pool can be expired, each
// periodic refill finds the pool full and allocates nothing, and the next
// issuance discovers there is nothing usable and falls through to the
// synchronous path - failing, if the service is down, after any number of
// refill passes that could have replaced the entries instead.
func TestAnExpiredEntryDoesNotCountTowardTheTarget(t *testing.T) {
	c := &Client{cfg: Config{PoolSize: 4, LowWaterMark: 1}, log: logger.NewSimple("test")}
	p := newPool(c)

	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	p.push(entryAt(1, past), entryAt(2, future), entryAt(3, past), entryAt(4, past))

	require.Equal(t, 0, p.needed(), "the pool looks full before the sweep, which is the bug")

	assert.Equal(t, 3, p.sweepExpired())
	assert.Equal(t, 1, p.size(), "only the live entry may remain")
	assert.Equal(t, 3, p.needed(), "refill must now see the real deficit")

	// Swept, not dropped: the service still holds those indices reserved
	// to this issuer, so each one has to be marked INVALID.
	p.mu.Lock()
	queued := len(p.stale)
	p.mu.Unlock()
	assert.Equal(t, 3, queued, "a swept entry is still allocated on the service")

	// And the remaining entry is the live one, not whichever happened to
	// be last.
	entry, ok := p.take()
	require.True(t, ok)
	assert.Equal(t, uint64(2), entry.Index)
}

// A sweep of a pool with nothing expired changes nothing, so the periodic
// pass costs an idle deployment no allocations and no PATCHes.
func TestASweepOfALivePoolChangesNothing(t *testing.T) {
	c := &Client{cfg: Config{PoolSize: 2, LowWaterMark: 1}, log: logger.NewSimple("test")}
	p := newPool(c)
	p.push(entryAt(1, time.Now().Add(time.Hour)), entryAt(2, time.Now().Add(time.Hour)))

	assert.Equal(t, 0, p.sweepExpired())
	assert.Equal(t, 2, p.size())
	assert.Equal(t, 0, p.needed())
}

// Reclamation runs on the one refill worker, before refill does, so an
// unbounded drain is a pool that is not filled for as long as the drain
// takes.
//
// Each release is a PATCH that can take the whole request timeout, and the
// backlog holds up to maxStaleBacklog entries: draining it whole can leave
// the pool untouched for minutes, with every issuance falling through to
// the synchronous path meanwhile. A pass must therefore stop and leave the
// rest for the next one.
func TestReclaimStopsSoItCannotStarveRefill(t *testing.T) {
	var released atomic.Int64
	server := statusOnlyServer(t, func(w http.ResponseWriter, _ *http.Request) {
		released.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	c := fastPoolClient(t, server.URL, 1, time.Second)

	p := newPool(c)
	queued := p.maxInvalidatePerPass + 10
	p.mu.Lock()
	for i := range queued {
		p.stale = append(p.stale, entryAt(uint64(i), time.Now().Add(-time.Hour)))
	}
	p.mu.Unlock()

	p.invalidateStale(t.Context())

	assert.Equal(t, int64(p.maxInvalidatePerPass), released.Load(), "one pass must stop at its budget")

	// What it did not reach is still queued, in order, so the next pass
	// starts where this one stopped and no slot is forgotten.
	p.mu.Lock()
	remaining := append([]Entry{}, p.stale...)
	p.mu.Unlock()
	require.Len(t, remaining, queued-p.maxInvalidatePerPass)
	assert.Equal(t, uint64(p.maxInvalidatePerPass), remaining[0].Index,
		"the next pass must resume at the first entry this one did not reach")

	// And the next pass finishes the job.
	p.invalidateStale(t.Context())
	assert.Equal(t, int64(queued), released.Load())
	p.mu.Lock()
	assert.Empty(t, p.stale)
	p.mu.Unlock()
}

// A pass that overruns its time budget on the very first release still
// makes progress, rather than parking the queue because one slow release
// spent the whole budget.
func TestReclaimAlwaysReleasesAtLeastOne(t *testing.T) {
	var released atomic.Int64
	server := statusOnlyServer(t, func(w http.ResponseWriter, _ *http.Request) {
		released.Add(1)
		time.Sleep(60 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})
	c := fastPoolClient(t, server.URL, 1, time.Second)

	p := newPool(c)
	// A budget already spent by the time the first release returns.
	p.invalidateBudget = 10 * time.Millisecond
	p.mu.Lock()
	p.stale = []Entry{entryAt(1, time.Now()), entryAt(2, time.Now())}
	p.mu.Unlock()

	p.invalidateStale(t.Context())

	assert.Equal(t, int64(1), released.Load(), "the budget is checked after the first release, never before it")
	p.mu.Lock()
	assert.Len(t, p.stale, 1)
	p.mu.Unlock()
}
