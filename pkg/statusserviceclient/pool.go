package statusserviceclient

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Entry is one pre-allocated status-list slot: a (list_url, index) pair
// returned by POST /allocate, not yet embedded in any issued credential.
type Entry struct {
	// ListURL is the full verifier-facing Status List Token URL, exactly as
	// returned by the status service - this is what belongs in a
	// credential's `status.status_list.uri` claim.
	ListURL string
	// ListID is ListURL's final path segment, extracted client-side since
	// the allocate response does not return it separately. It is what
	// PATCH /status/{listID}/{idx} needs, and is otherwise not meaningful
	// on its own.
	//
	// This is a CONTRACT with the status service that the client cannot
	// verify: it assumes a list URL ends in the list's own id, so that the
	// resource a verifier fetches at ListURL and the resource a PATCH
	// updates at {IngestionURL}/status/{ListID} are the same list. A
	// service whose ids are themselves multi-segment - ".../lists/t-a/abc"
	// meaning the list "t-a/abc" - would have its id truncated here, and
	// updates would land on a list no verifier reads. Nothing in the
	// allocate response distinguishes that case from an ordinary path
	// prefix, so it cannot be detected client-side; it is written down
	// here instead. The spellings that CAN be detected - an escaped
	// slash, a dot segment, an id that does not re-escape to what was
	// sent - are refused by ListIDFromURL.
	ListID string
	// Index is this credential's position within the list - the
	// `status.status_list.idx` claim value.
	Index uint64
	// Exp is the expiration the status service actually used for this
	// entry (its own configured maximum, unless Config.AllocateExpiry
	// asked for something else).
	Exp time.Time
}

// pool holds a client's local cache of pre-allocated Entry values and keeps
// it topped up in the background. See the package doc comment for the
// design rationale (why pool-based, why in-memory-only, why low-water-mark
// plus periodic refill).
type pool struct {
	c *Client

	mu      sync.Mutex
	entries []Entry

	// stale holds entries take() discarded because they had expired. They
	// are still ALLOCATED on the status service, so dropping them locally
	// and saying nothing leaves a VALID, unreferenced index reserved to us
	// forever - and unlike the restart loss documented in the package
	// comment, which costs a pool's worth once, this accrues on every
	// idle-then-refill cycle and grows without bound.
	//
	// Drained by the refill loop rather than by take(), because take() is
	// on the issuance path: a PATCH there is exactly the synchronous call
	// to the status service that the pool exists to keep out of it.
	stale []Entry

	// wake is signalled (non-blocking) whenever the pool drops to or below
	// LowWaterMark, to trigger an immediate refill attempt instead of
	// waiting for the next periodic tick.
	wake chan struct{}

	// invalidateBudget and maxInvalidatePerPass bound one pass over the
	// stale queue, so it cannot hold the single refill worker for the
	// whole backlog. Fields rather than constants because they are this
	// pool's pacing, and a test that has to wait out the real ones is a
	// test nobody runs.
	invalidateBudget     time.Duration
	maxInvalidatePerPass int
}

// maxStaleBacklog bounds the queue above.
//
// Marking is best-effort and one-shot, like invalidateUnusable itself, so
// the queue only grows while the status service is refusing PATCHes - and
// a client that cannot reach the service is already leaving indexes that
// read VALID, which is the failure this bounds rather than fixes. Dropping
// the oldest leaves one such index, which is what not having queued it at
// all would have left; growing without limit costs memory, which is worse.
const maxStaleBacklog = 1024

func newPool(c *Client) *pool {
	return &pool{
		c:                    c,
		wake:                 make(chan struct{}, 1),
		invalidateBudget:     defaultInvalidateBudget,
		maxInvalidatePerPass: defaultMaxInvalidatePerPass,
	}
}

// take pops one usable entry from the pool, returning (Entry{}, false) if
// none is left.
//
// Entries are discarded rather than returned once their Exp has passed. The
// pool is a cache of slots the status service has already committed to, and
// nothing refreshes them while they sit here - so on a quiet issuer an entry
// can go stale before it is ever used, and handing it out would put an
// already-expired status_list reference into an issued credential, where a
// verifier resolving it is the one who finds out.
//
// Discarded locally is not the end of it: the index is still allocated to
// this issuer on the service, so each one goes on the invalidation queue to be
// marked INVALID by the refill loop. Without that, a quiet issuer that
// idles and refills repeatedly consumes list capacity it never uses, one
// index per cycle, for as long as it runs.
//
// This pops from the end, so the oldest entries are the last to be reached
// and the most likely to have expired; discarding is what stops them
// accumulating at the bottom of the slice forever.
func (p *pool) take() (Entry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var e Entry
	found := false
	discarded := 0
	for len(p.entries) > 0 {
		candidate := p.entries[len(p.entries)-1]
		p.entries = p.entries[:len(p.entries)-1]
		if p.c.expired(candidate) {
			// Queued, not just dropped: the service still has this index
			// reserved to us. See the stale field.
			p.queueStaleLocked(candidate)
			discarded++
			continue
		}
		e = candidate
		found = true
		break
	}

	if discarded > 0 {
		// Wake the refill loop even if the pool is still comfortably full,
		// so the PATCH happens promptly rather than at the next tick.
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}

	if !found {
		// Signal a refill: the pool is empty, or held nothing but stale
		// entries, and either way it needs topping up.
		select {
		case p.wake <- struct{}{}:
		default:
		}
		return Entry{}, false
	}

	if len(p.entries) <= p.c.cfg.LowWaterMark {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
	return e, true
}

// queueStaleLocked adds an expired entry to the invalidation queue. Callers hold
// p.mu.
func (p *pool) queueStaleLocked(e Entry) {
	if len(p.stale) >= maxStaleBacklog {
		dropped := p.stale[0]
		p.stale = p.stale[1:]
		p.c.log.Error(nil, "the status-entry invalidation backlog is full; dropping the oldest entry, whose index goes on reading VALID",
			"list_url", redactURL(dropped.ListURL), "index", dropped.Index, "backlog", maxStaleBacklog)
	}
	p.stale = append(p.stale, e)
}

// invalidateStale marks every queued stale entry INVALID on the status
// service, so an index that expired in the pool does not go on reading
// VALID. It gives no capacity back - see invalidateUnusable - and the queue
// exists so that the PATCHes stay off the issuance path.
//
// The queue is drained under the lock and the PATCHes are sent outside it:
// a network call with the pool mutex held would block every take() for the
// duration, which is the issuance path this whole package is arranged to
// keep clear.
//
// One shot per entry, matching invalidateUnusable's own contract - a PATCH
// that does not land leaves the index reading VALID, which is exactly what
// not trying leaves. Re-queueing a failed one would turn an unreachable
// service into unbounded growth instead.
func (p *pool) invalidateStale(ctx context.Context) {
	// Bounded, because this runs on the ONLY refill worker and refill
	// comes after it.
	//
	// Every entry is a PATCH that can take the whole request timeout - ten
	// seconds by default - and the backlog holds up to maxStaleBacklog
	// entries. Draining it whole means a pass that leaves the pool
	// untouched for as long as that takes: fifty timed-out PATCHes is
	// eight minutes during which no entry is allocated, every issuance
	// falls through to the synchronous path, and the pool it was meant to
	// fill stays empty. An index that goes on reading VALID one pass
	// longer costs nothing anyone can observe; refill starved for eight
	// minutes costs every issuance in them.
	//
	// So each pass gets a budget, and what it does not reach goes back on
	// the FRONT of the queue for the next one. Unattempted entries are
	// re-queued; one that was attempted and failed is still dropped on the
	// floor, as invalidateUnusable's one-shot contract says, so an
	// unreachable service cannot grow the backlog.
	deadline := time.Now().Add(p.invalidateBudget)

	p.mu.Lock()
	stale := p.stale
	p.stale = nil
	p.mu.Unlock()

	for i, e := range stale {
		if ctx.Err() != nil {
			// Shutting down. The rest stay unmarked, which is the
			// bounded restart loss the package comment already describes.
			return
		}
		if i >= p.maxInvalidatePerPass || (i > 0 && time.Now().After(deadline)) {
			p.requeueStale(stale[i:])
			return
		}
		p.c.invalidateUnusable(ctx, e)
	}
}

// defaultInvalidateBudget is how long one pass over the stale queue may
// spend before handing the worker back to refill.
//
// About a third of the default refill interval: long enough to clear an
// ordinary backlog in one pass, short enough that a pathological one still
// leaves most of the interval for allocation. It is checked AFTER the
// first entry rather than before it, so a pass always makes progress even
// when a single PATCH overruns the whole budget - otherwise one slow
// service would park the queue for ever.
const defaultInvalidateBudget = 10 * time.Second

// defaultMaxInvalidatePerPass is how many entries one pass may mark.
//
// It bounds a pass that is fast but enormous - a service failing quickly
// rather than slowly - so the worker returns to refill instead of working
// through a full backlog in one go.
const defaultMaxInvalidatePerPass = 32

// requeueStale puts entries this pass did not reach back at the FRONT of
// the queue, oldest first, so the next pass starts where this one stopped.
//
// The cap is honoured here as it is in queueStaleLocked: if entries were
// queued while this pass ran, the oldest are the ones dropped, and they
// are named in the log for the same reason.
func (p *pool) requeueStale(unreached []Entry) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.stale = append(append([]Entry{}, unreached...), p.stale...)
	for len(p.stale) > maxStaleBacklog {
		dropped := p.stale[0]
		p.stale = p.stale[1:]
		p.c.log.Error(nil, "the status-entry invalidation backlog is full; dropping the oldest entry, whose index goes on reading VALID",
			"list_url", redactURL(dropped.ListURL), "index", dropped.Index, "backlog", maxStaleBacklog)
	}
}

// sweepExpired moves every entry that has expired out of the pool and onto
// the invalidation queue, and reports how many.
//
// Without it an expired entry still counts toward PoolSize, because only
// take() ever removes one. After an idle spell every entry can be expired
// and each periodic refill still finds the pool full, allocating nothing;
// the next issuance then discovers there is nothing usable and falls
// through to the synchronous path - during an outage, failing, after any
// number of refill passes that could have replaced the entries and
// reported the pool healthy instead.
func (p *pool) sweepExpired() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	live := p.entries[:0]
	swept := 0
	for _, e := range p.entries {
		if p.c.expired(e) {
			// Queued, not dropped: the service still holds this index
			// reserved to us, exactly as in take().
			p.queueStaleLocked(e)
			swept++
			continue
		}
		live = append(live, e)
	}
	p.entries = live
	return swept
}

// size returns the current pool size (for tests/observability).
func (p *pool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// push appends freshly allocated entries.
func (p *pool) push(entries ...Entry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.entries = append(p.entries, entries...)
}

// needed returns how many more entries are needed to reach PoolSize.
func (p *pool) needed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.c.cfg.PoolSize - len(p.entries)
	if n < 0 {
		return 0
	}
	return n
}

// run is the background refill loop: wakes on a low-water-mark signal or a
// periodic tick, tops the pool back up to PoolSize (retrying indefinitely,
// with capped backoff, per entry - see Client.backgroundRetry), and stops
// when stopCh is closed. One refill pass allocates entries one at a time
// rather than in a single batched call, since the status service's
// /allocate endpoint has no batch form; each individual allocate call still
// gets its own retry-with-backoff.
func (p *pool) run(stopCh <-chan struct{}) {
	ctx, cancel := contextFromStop(stopCh)
	defer cancel()

	p.pass(ctx)

	ticker := time.NewTicker(p.c.cfg.RefillInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-p.wake:
			p.pass(ctx)
		case <-ticker.C:
			p.pass(ctx)
		}
	}
}

// pass is one cycle of the refill loop: drop what has expired, mark what
// the budget allows, then top the pool back up.
//
// Sweeping first is what makes the deficit refill works from a count of
// USABLE entries, and it also puts anything that expired while the pool
// sat idle in front of this pass's marking rather than the next one's.
func (p *pool) pass(ctx context.Context) {
	if swept := p.sweepExpired(); swept > 0 {
		p.c.log.Debug("swept expired status entries out of the pool", "entries", swept)
	}
	p.invalidateStale(ctx)
	p.refill(ctx)
}

// refill allocates entries until the pool reaches PoolSize or ctx is
// cancelled (Close was called). A run of allocation failures (status
// service down) stops this pass early - the next wake or tick tries again
// - rather than spinning tightly; retry() inside allocateOnce's caller
// already backs off within a single allocation attempt's own retry budget,
// but backgroundRetry has no maxElapsed, so a single stuck allocate call
// legitimately keeps retrying (with growing, capped backoff) across the
// whole gap until it succeeds or ctx is cancelled - it does not return
// control to this loop meanwhile. That is intentional: it is exactly the
// "make every effort to recover" behaviour requested, applied to filling
// the pool rather than to a single credential's issuance.
func (p *pool) refill(ctx context.Context) {
	for p.needed() > 0 {
		var entry Entry
		err := retry(ctx, p.c.backgroundRetry(), func(ctx context.Context) error {
			e, err := p.c.allocateOnce(ctx)
			if err != nil {
				return err
			}
			// An entry born inside the expiry skew must not go into the
			// pool. take() would discard it on the way out and signal
			// another refill, and since the cause - AllocateExpiry or the
			// service's own maximum lifetime being shorter than the skew -
			// is a configuration fact, every replacement is born the same
			// way. That is a hot loop consuming a remote VALID slot per
			// iteration, for as long as the process runs.
			//
			// backgroundRetry has no maxElapsed, so this MUST be permanent
			// or the retry itself would spin on it.
			if p.c.expired(e) {
				p.c.invalidateUnusable(ctx, e)
				return permanent(fmt.Errorf("status service allocated an entry expiring at %s, within the %s skew: check AllocateExpiry against the service's maximum lifetime",
					e.Exp.Format(time.RFC3339), entryExpirySkew))
			}
			entry = e
			return nil
		})
		if err != nil {
			// ctx cancelled (Close), or a permanent error (e.g. our own
			// key is no longer trusted). Either way, stop this pass; the
			// next wake/tick will try again for a transient cause, and
			// Close will have torn everything down for the ctx-cancelled
			// case.
			if ctx.Err() != nil {
				return
			}
			p.c.log.Error(err, "pool refill: permanently failed to allocate a status-list entry; will retry on the next cycle")
			return
		}
		p.push(entry)
	}
}

// contextFromStop adapts a <-chan struct{} "stop" signal (as Client uses
// throughout, to match its own Close() shape) to a context.Context, for the
// retry() helper which is expressed in terms of context.
func contextFromStop(stopCh <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// Take returns one pre-allocated Entry, immediately if the pool is
// non-empty. If the pool is empty, it falls back to one bounded, retried
// synchronous allocation (bounded by Config.TakeFallbackTimeout) so a cold
// start or a burst that outpaces the background refill still works. If that
// fallback also fails, it returns ErrPoolExhausted wrapping the underlying
// cause; the caller (internal/issuer/apiv1) decides what to do next per its
// configured degraded mode.
func (c *Client) Take(ctx context.Context) (Entry, error) {
	if e, ok := c.pool.take(); ok {
		return e, nil
	}

	var entry Entry
	err := retry(ctx, c.foregroundRetry(), func(ctx context.Context) error {
		e, err := c.allocateOnce(ctx)
		if err != nil {
			return err
		}
		// The same check pool.take applies, for the same reason: an entry
		// too close to expiry must not reach a credential. A freshly
		// allocated one can still fail it - if AllocateExpiry or the
		// service's own maximum lifetime is shorter than entryExpirySkew,
		// every allocation is born inside the window - so this is retried
		// rather than silently accepted, and a caller that keeps failing
		// gets a configuration error rather than an unusable reference.
		if c.expired(e) {
			// The entry is already RESERVED on the service. Dropping it and
			// retrying consumes another remote VALID slot every attempt,
			// and the condition that caused it - AllocateExpiry or the
			// service's own maximum lifetime being shorter than the skew -
			// is a configuration fact that will not change between
			// attempts. So hand this one back and stop: at most one slot is
			// spent, and the caller gets the configuration error straight
			// away instead of after the whole retry budget.
			c.invalidateUnusable(ctx, e)
			return permanent(fmt.Errorf("status service allocated an entry expiring at %s, within the %s skew: check AllocateExpiry against the service's maximum lifetime",
				e.Exp.Format(time.RFC3339), entryExpirySkew))
		}
		entry = e
		return nil
	})
	if err != nil {
		return Entry{}, joinPoolExhausted(err)
	}
	return entry, nil
}

func joinPoolExhausted(cause error) error {
	return &poolExhaustedError{cause: cause}
}

type poolExhaustedError struct{ cause error }

func (e *poolExhaustedError) Error() string {
	return ErrPoolExhausted.Error() + ": " + e.cause.Error()
}
func (e *poolExhaustedError) Unwrap() []error { return []error{ErrPoolExhausted, e.cause} }

// invalidateUnusable marks an entry INVALID that was allocated but can
// never be issued.
//
// It does NOT give the index back. siros-status-service allocates by
// advancing a per-list cursor (ReserveCursorAndRecord: `cursor = cursor + 1`)
// and has no release API; PATCH /status only writes the bitmap and
// schedules a republish, leaving the cursor where it is. The capacity is
// spent the moment the index is allocated, whatever happens next, and this
// does not change that.
//
// What it does is settle what the index SAYS. An allocated-but-unissued
// index reads VALID - zero in the bitmap - so anything that ever cites it
// in a credential would verify. Writing INVALID makes it read as revoked
// instead, which is the honest answer for an index no credential was
// issued against.
//
// Best-effort and one-shot on purpose: this runs on a path that is already
// failing, and retrying would spend the caller's remaining time budget on
// cleanup rather than on the error it is about to return. A PATCH that does
// not land leaves the index reading VALID, which is the same as not having
// tried - never worse.
func (c *Client) invalidateUnusable(ctx context.Context, e Entry) {
	// Bounded on its own, because the HTTP client may not be. New only
	// sets a Timeout on a client it creates itself; a caller that passes
	// one without a deadline leaves the request bounded by nothing, and
	// this runs on the ONLY refill worker, whose context carries
	// cancellation but no deadline. A single stalled PATCH would then
	// hold the worker - and Close behind it - for as long as the service
	// kept the connection open.
	ctx, cancel := context.WithTimeout(ctx, invalidateTimeout)
	defer cancel()

	listID, err := ListIDFromURL(e.ListURL)
	if err != nil {
		c.log.Error(err, "cannot determine the list ID to invalidate an unusable status entry", "list_url", redactURL(e.ListURL))
		return
	}
	if err := c.setStatusOnce(ctx, listID, e.Index, StatusInvalid); err != nil {
		c.log.Error(err, "could not mark an unusable status entry INVALID; the index stays spent and reads VALID",
			"list_id", listID, "index", e.Index)
	}
}
