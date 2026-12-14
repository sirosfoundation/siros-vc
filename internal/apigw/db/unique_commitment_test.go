package db

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/sirosfoundation/siros-vc/pkg/claimpath"
	"sync"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/testsupport/sqltest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testUniqueCommitmentStoreContract: one commitment per key, whichever
// writer reaches the database first; a refused accept leaves no commitment
// it stored, and a commitment another accept relies on stays; a reservation
// holds its keys until it is kept or released; a reset
// needs a commitment on record, and its evidence reference resets one
// commitment.
func testUniqueCommitmentStoreContract(t *testing.T, store *UniqueCommitments) {
	ctx := t.Context()
	now := time.Now()
	keyOf := func(person string) UniqueCommitmentKey {
		return UniqueCommitmentKey{Scope: "nym_auth", Path: claimpath.Keys("eu.europa.ec.eudi.nym_auth.1", "psc"), KeyHash: []byte("key of " + person)}
	}
	key := keyOf("a person")
	first, second := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	accept := func(commitments ...UniqueCommitment) error { return reserveAndKeep(ctx, store, commitments, now) }
	conflictAt := func(t *testing.T, err error, index int, msg string) {
		t.Helper()
		var conflict *UniqueCommitmentConflict
		require.ErrorAs(t, err, &conflict, msg)
		assert.Equal(t, index, conflict.Index, msg)
	}

	_, err := store.Find(ctx, key)
	assert.ErrorIs(t, err, ErrNoDocuments, "nothing is on record before a commitment is accepted")
	require.NoError(t, accept(UniqueCommitment{key, first}))
	record, err := store.Find(ctx, key)
	require.NoError(t, err)
	assert.WithinDuration(t, now, record.AcceptedAt, time.Second, "the record tells when it was accepted")
	conflictAt(t, accept(UniqueCommitment{key, second}), 0, "the first commitment stays")
	require.NoError(t, accept(UniqueCommitment{key, first}), "the same commitment is accepted again")

	// A refused accept removes the commitment it stored for another key,
	// and leaves the one another accept stored.
	fresh, shared := keyOf("a fresh person"), keyOf("a shared person")
	conflictAt(t, accept(UniqueCommitment{fresh, first}, UniqueCommitment{key, second}), 1, "the second key holds another commitment")
	_, err = store.Find(ctx, fresh)
	assert.ErrorIs(t, err, ErrNoDocuments, "the refused accept leaves nothing it stored")
	require.NoError(t, accept(UniqueCommitment{shared, first}))
	conflictAt(t, accept(UniqueCommitment{shared, first}, UniqueCommitment{key, second}), 1, "the second key holds another commitment")
	_, err = store.Find(ctx, shared)
	assert.NoError(t, err, "the refused accept leaves what another accept stored")

	// A row that an accept relied on stays when the accept that stored it
	// fails and releases what it stored.
	relied, err := storedKeyOf(keyOf("a relied-on person"))
	require.NoError(t, err)
	stored := uniqueCommitmentRow{Scope: relied.Scope, Path: relied.Path, KeyHash: relied.KeyHash, Commitment: "c", AcceptedAt: now.UTC(), ReleasableBy: "storer"}
	require.NoError(t, store.backend.insertCommitment(ctx, stored))
	require.NoError(t, store.backend.keepCommitments(ctx, []uniqueCommitmentRow{stored}, stored.ReleasableBy))
	require.NoError(t, store.backend.releaseCommitment(ctx, relied, "storer"))
	_, err = store.backend.record(ctx, relied)
	require.NoError(t, err, "the kept row stays")
	unkept, err := storedKeyOf(keyOf("an unkept person"))
	require.NoError(t, err)
	stored.KeyHash = unkept.KeyHash
	require.NoError(t, store.backend.insertCommitment(ctx, stored))
	require.NoError(t, store.backend.releaseCommitment(ctx, unkept, "storer"))
	_, err = store.backend.record(ctx, unkept)
	assert.ErrorIs(t, err, ErrNoDocuments, "the storer releases a row nobody kept")

	// A row an accept left releasable past its lease, as a crash leaves it,
	// gives way to the next accept. A row within its lease conflicts.
	for _, tc := range []struct {
		person   string
		age      time.Duration
		replaced bool
	}{
		{person: "a person whose accept crashed", age: releasableLease + time.Minute, replaced: true},
		{person: "a person whose accept runs", age: releasableLease - time.Minute},
	} {
		left, err := storedKeyOf(keyOf(tc.person))
		require.NoError(t, err)
		require.NoError(t, store.backend.insertCommitment(ctx, uniqueCommitmentRow{Scope: left.Scope, Path: left.Path, KeyHash: left.KeyHash,
			Commitment: base64.RawURLEncoding.EncodeToString(first), AcceptedAt: now.Add(-tc.age).UTC(), ReleasableBy: "left"}))
		if !tc.replaced {
			conflictAt(t, accept(UniqueCommitment{keyOf(tc.person), second}), 0, "a row within its lease conflicts")
			continue
		}
		require.NoError(t, accept(UniqueCommitment{keyOf(tc.person), second}), "the next accept replaces a row past its lease")
		conflictAt(t, accept(UniqueCommitment{keyOf(tc.person), first}), 0, "the commitment that replaced it is kept")
	}

	// Of concurrent writers on a fresh key, one is accepted and the others
	// conflict with its commitment.
	racing := keyOf("another person")
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = accept(UniqueCommitment{racing, bytes.Repeat([]byte{byte(10 + i)}, 32)}) })
	}
	wg.Wait()
	winners := 0
	for i, err := range errs {
		if err == nil {
			winners++
			require.NoError(t, accept(UniqueCommitment{racing, bytes.Repeat([]byte{byte(10 + i)}, 32)}), "the winner's commitment is on record")
			continue
		}
		conflictAt(t, err, 0, "every other writer conflicts")
	}
	assert.Equal(t, 1, winners, "one writer is accepted")

	approval := UniqueCommitmentReset{ApprovedBy: "operator", EvidenceRef: "case-1", At: now}
	require.NoError(t, resetApproved(ctx, store, key, approval))
	require.NoError(t, accept(UniqueCommitment{key, second}), "after a reset the next commitment is stored")

	assert.ErrorIs(t, resetApproved(ctx, store, keyOf("nobody on record"), approval), ErrNoDocuments, "a reset needs a commitment on record")
	assert.ErrorIs(t, resetApproved(ctx, store, key, approval), ErrResetEvidenceUsed, "an evidence reference resets one commitment")
	conflictAt(t, accept(UniqueCommitment{key, first}), 0, "a refused reset leaves the commitment on record")
	assert.NoError(t, resetApproved(ctx, store, key, UniqueCommitmentReset{ApprovedBy: "operator", EvidenceRef: "Case-1", At: now}),
		"evidence references that differ in case are distinct")
	require.NoError(t, accept(UniqueCommitment{key, first}))
	assert.NoError(t, resetApproved(ctx, store, key, UniqueCommitmentReset{ApprovedBy: "operator", EvidenceRef: "Case-1 ", At: now}),
		"evidence references that differ by a trailing space are distinct")

	// Of two accepts that share a fresh row, the second runs while the first
	// stores its other commitment. The row outlasts them when either succeeds.
	held := keyOf("a held person")
	require.NoError(t, accept(UniqueCommitment{held, second}))
	for i, tc := range []struct{ firstFails, secondFails, stays bool }{
		{firstFails: true, secondFails: true},
		{firstFails: true, stays: true},
		{secondFails: true, stays: true},
	} {
		shared := keyOf(fmt.Sprintf("a person two accepts share %d", i))
		other := func(call string, fails bool) UniqueCommitment {
			if fails {
				return UniqueCommitment{held, first}
			}
			return UniqueCommitment{keyOf(fmt.Sprintf("a person of the %s call %d", call, i)), first}
		}
		outcome := func(t *testing.T, fails bool, err error) {
			t.Helper()
			if fails {
				conflictAt(t, err, 1, "the other commitment conflicts")
				return
			}
			assert.NoError(t, err)
		}
		firstOther := other("first", tc.firstFails)
		during := func() {
			outcome(t, tc.secondFails, reserveAndKeep(ctx, store, []UniqueCommitment{{shared, first}, other("second", tc.secondFails)}, now))
		}
		outcome(t, tc.firstFails, reserveAndKeep(ctx, interleaved(t, store, firstOther.Key, during), []UniqueCommitment{{shared, first}, firstOther}, now))
		_, err = store.Find(ctx, shared)
		if tc.stays {
			assert.NoError(t, err, "the row stays when an accept succeeded: %+v", tc)
		} else {
			assert.ErrorIs(t, err, ErrNoDocuments, "two refused accepts leave nothing")
		}
	}

	// A reservation holds its key until it is kept or released, and a
	// released one leaves the key to another commitment.
	released := keyOf("a person whose issuance failed")
	reserved, err := store.Reserve(ctx, []UniqueCommitment{{released, first}}, now)
	require.NoError(t, err)
	conflictAt(t, accept(UniqueCommitment{released, second}), 0, "the reservation holds the key")
	require.NoError(t, reserved.Release(ctx))
	_, err = store.Find(ctx, released)
	assert.ErrorIs(t, err, ErrNoDocuments, "the released reservation leaves nothing")
	require.NoError(t, accept(UniqueCommitment{released, second}), "another commitment takes the released key")

	// A keep that fails refuses the batch and leaves no row of it.
	batch := []UniqueCommitment{{keyOf("a person of a failed keep"), first}, {keyOf("another person of a failed keep"), first}}
	failedKeep := &UniqueCommitments{Service: store.Service, backend: failedKeepBackend{store.backend}}
	assert.ErrorIs(t, reserveAndKeep(ctx, failedKeep, batch, now), errKeepFailed)
	for _, c := range batch {
		_, err = store.Find(ctx, c.Key)
		assert.ErrorIs(t, err, ErrNoDocuments, "the failed keep leaves nothing")
	}

	// An accept that succeeds holds each of its rows, also one a reset removed
	// while the accept stored another.
	removed, later := keyOf("a person reset during an accept"), keyOf("a person accepted after that reset")
	during := func() {
		require.NoError(t, resetApproved(ctx, store, removed, UniqueCommitmentReset{ApprovedBy: "operator", EvidenceRef: "case-during", At: now}))
	}
	require.NoError(t, reserveAndKeep(ctx, interleaved(t, store, later, during), []UniqueCommitment{{removed, first}, {later, first}}, now))
	_, err = store.Find(ctx, removed)
	assert.NoError(t, err, "the accept stored the removed row again")
	conflictAt(t, accept(UniqueCommitment{removed, second}), 0, "the row stored again is kept")

	// A reset that lost to a reset under the same evidence reference leaves
	// the approval that reset relies on.
	contested := keyOf("a contested person")
	require.NoError(t, accept(UniqueCommitment{contested, first}))
	sameRef := UniqueCommitmentReset{ApprovedBy: "operator", EvidenceRef: "case-contested", At: now}
	during = func() {
		assert.NoError(t, resetApproved(ctx, store, contested, sameRef), "the reset that runs first succeeds")
	}
	contestedRecord, err := store.Find(ctx, contested)
	require.NoError(t, err)
	contestedRef := sameRef
	contestedRef.RecordToken = contestedRecord.Token
	assert.ErrorIs(t, interleaved(t, store, contested, during).Reset(ctx, contested, contestedRef), ErrNoDocuments, "the other found the commitment gone")
	k, err := storedKeyOf(contested)
	require.NoError(t, err)
	_, err = store.backend.resetPrevious(ctx, k, sameRef.EvidenceRef)
	assert.NoError(t, err, "the approval of the reset that succeeded stays")

	testAFailedKeepLeavesNothingBehind(t, store, keyOf, first, second, now)
}

// A keep that made its rows permanent and then failed must not leave them.
//
// keepCommitments clears releasable_by and release removes a row BY its
// releasable_by, so between the two there was a window in which a refusal
// had nothing left to remove: the rows stayed, permanent, holding a
// commitment no credential was ever issued for, and the next wallet to
// present it was refused until an operator reset them by hand. Both ways
// into that window are here.
func testAFailedKeepLeavesNothingBehind(
	t *testing.T,
	store *UniqueCommitments,
	keyOf func(string) UniqueCommitmentKey,
	first, second []byte,
	now time.Time,
) {
	ctx := t.Context()

	// The row is free again if a later reservation of a DIFFERENT
	// commitment is accepted: a row left behind would refuse it.
	freeAgain := func(t *testing.T, key UniqueCommitmentKey) {
		t.Helper()
		_, err := store.Find(ctx, key)
		assert.ErrorIs(t, err, ErrNoDocuments, "a refused keep must leave nothing on record")
		assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now),
			"another commitment for the same key must still be acceptable")
	}

	t.Run("the confirming read fails after the rows were kept", func(t *testing.T) {
		key := keyOf("unconfirmed keep")
		faulty := &UniqueCommitments{Service: store.Service, backend: &unreadableAfterKeep{uniqueCommitmentBackend: store.backend}}

		err := reserveAndKeep(ctx, faulty, []UniqueCommitment{{key, first}}, now)
		require.ErrorIs(t, err, errRecordUnreadable, "the keep must fail")
		freeAgain(t, key)
	})

	// A keep gives back only the rows IT made permanent. Both of the ways
	// a call can find a permanent row it did not keep are here: a retry of
	// a commitment already issued against, and a concurrent reservation of
	// the same commitment whose keep won. Undoing either removed the record
	// of an issued credential and let the key accept a different commitment
	// with no operator reset.
	t.Run("a retry whose keep fails leaves the issuance it retried", func(t *testing.T) {
		key := keyOf("retried keep")
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now),
			"the first issuance keeps the commitment")

		faulty := &UniqueCommitments{Service: store.Service, backend: &unreadableAfterKeep{uniqueCommitmentBackend: store.backend}}
		require.ErrorIs(t, reserveAndKeep(ctx, faulty, []UniqueCommitment{{key, first}}, now), errRecordUnreadable,
			"the retry's keep must fail")

		_, findErr := store.Find(ctx, key)
		require.NoError(t, findErr, "the commitment the first issuance kept must still be on record")
		var conflict *UniqueCommitmentConflict
		assert.ErrorAs(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now), &conflict,
			"and the key must still refuse a different commitment")
	})

	t.Run("a keep that fails after another reservation kept the same commitment leaves it", func(t *testing.T) {
		key := keyOf("shared commitment")
		faulty := &UniqueCommitments{Service: store.Service, backend: &unreadableAfterKeep{uniqueCommitmentBackend: store.backend}}

		// One reservation stores the row and holds it.
		reservation, err := faulty.Reserve(ctx, []UniqueCommitment{{key, first}}, now)
		require.NoError(t, err)

		// Another reserves the same commitment and keeps it: a credential
		// is issued against this row, by that call.
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now))

		// The first one's keep then fails after its own update ran.
		require.ErrorIs(t, reservation.Keep(ctx), errRecordUnreadable)

		_, findErr := store.Find(ctx, key)
		require.NoError(t, findErr, "the commitment the other reservation kept must still be on record")
		var conflict *UniqueCommitmentConflict
		assert.ErrorAs(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now), &conflict,
			"and the key must still refuse a different commitment")
	})

	t.Run("a keep that fails after another reservation issued against the row it kept leaves it", func(t *testing.T) {
		// The mirror of the case above, and the one the kept_by match
		// alone does not answer: THIS call is the one that made the row
		// permanent, so the row is its own to give back - but another
		// reservation of the same commitment relied on that and issued a
		// credential before this one failed.
		key := keyOf("shared after keep")
		faulty := &UniqueCommitments{Service: store.Service, backend: &keptThenUnreadable{uniqueCommitmentBackend: store.backend}}

		reservation, err := faulty.Reserve(ctx, []UniqueCommitment{{key, first}}, now)
		require.NoError(t, err)

		// Its keep claims the row and then fails on the confirming
		// read, with the other reservation's whole keep in between.
		faulty.backend.(*keptThenUnreadable).between = func() {
			assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now),
				"the other reservation keeps the commitment and issues against it")
		}
		require.ErrorIs(t, reservation.Keep(ctx), errRecordUnreadable)

		_, findErr := store.Find(ctx, key)
		require.NoError(t, findErr, "the commitment the other reservation issued against must still be on record")
		var conflict *UniqueCommitmentConflict
		assert.ErrorAs(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now), &conflict,
			"and the key must still refuse a different commitment")
	})

	t.Run("a keep that fails does not strand the row another reservation kept", func(t *testing.T) {
		// Two keys. The first holds a row another reservation made
		// permanent and still owns; the second fails this call's
		// confirming read. Disowning as the rows were READ left the
		// first owned by nobody - this call could not remove it,
		// because it was never its own, and its owner could not either,
		// because its kept_by was gone - so the commitment stayed
		// permanent with no credential ever issued against it, and the
		// key refused every other commitment until an operator reset it.
		shared, other := keyOf("stranded shared"), keyOf("stranded other")

		holder := &UniqueCommitments{Service: store.Service, backend: &keptThenUnreadable{uniqueCommitmentBackend: store.backend}}
		held, err := holder.Reserve(ctx, []UniqueCommitment{{shared, first}}, now)
		require.NoError(t, err)

		otherKey, err := storedKeyOf(other)
		require.NoError(t, err)
		holder.backend.(*keptThenUnreadable).between = func() {
			// The shared row is permanent and the holder's own. A
			// second reservation names it beside a key whose
			// confirming read then fails.
			failing := &UniqueCommitments{Service: store.Service, backend: &unreadableKeyAfterKeep{
				uniqueCommitmentBackend: store.backend, key: otherKey,
			}}
			assert.ErrorIs(t, reserveAndKeep(ctx, failing, []UniqueCommitment{{shared, first}, {other, first}}, now), errRecordUnreadable)
		}
		require.ErrorIs(t, held.Keep(ctx), errRecordUnreadable, "the holder's keep must fail too")

		// Neither reservation issued anything, so neither key may hold a
		// commitment.
		_, findErr := store.Find(ctx, shared)
		assert.ErrorIs(t, findErr, ErrNoDocuments, "a commitment no credential was issued against stayed permanent")
		_, findErr = store.Find(ctx, other)
		assert.ErrorIs(t, findErr, ErrNoDocuments)
		assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{shared, second}}, now),
			"and the key must be free to take another commitment with no reset")
	})

	t.Run("a keep must not rely on a row its owner took back before the disown", func(t *testing.T) {
		// The owner of a permanent row may still give it back. A call
		// that read the row as kept, and then disowned it after the
		// owner had already taken it back, disowned nothing - and
		// counted the round as kept anyway, issuing a credential
		// against a row that was no longer there. The key was then free
		// to take a different commitment with no reset: the fail-open
		// this store exists to prevent.
		key := keyOf("taken back before the disown")
		storedK, err := storedKeyOf(key)
		require.NoError(t, err)

		holder := &UniqueCommitments{Service: store.Service, backend: &keptThenUnreadable{uniqueCommitmentBackend: store.backend}}
		held, err := holder.Reserve(ctx, []UniqueCommitment{{key, first}}, now)
		require.NoError(t, err)

		issuer := &UniqueCommitments{Service: store.Service, backend: &takenBackBeforeDisown{
			uniqueCommitmentBackend: store.backend,
			before: func() {
				// What the owner's rollback leaves behind, done
				// directly because the owner is held inside its own
				// keep while this runs.
				row, err := store.backend.record(ctx, storedK)
				assert.NoError(t, err)
				_, err = store.backend.deleteCommitment(ctx, storedK, row.Commitment, row.Generation)
				assert.NoError(t, err)
			},
		}}
		holder.backend.(*keptThenUnreadable).between = func() {
			assert.NoError(t, reserveAndKeep(ctx, issuer, []UniqueCommitment{{key, first}}, now),
				"the second reservation must still end up holding a row of its own")
		}
		require.ErrorIs(t, held.Keep(ctx), errRecordUnreadable)

		_, findErr := store.Find(ctx, key)
		require.NoError(t, findErr, "the commitment the second reservation issued against must be on record")
		var conflict *UniqueCommitmentConflict
		assert.ErrorAs(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now), &conflict,
			"and the key must still refuse a different commitment")
	})

	t.Run("a reset removes only the record its approval was read from", func(t *testing.T) {
		// Two resets read the same commitment. The first removes it and
		// a reissuance records the SAME commitment again - a different
		// record, for a credential nobody approved removing. Deleting
		// by key and commitment alone, the second reset removed that
		// new record and reported success, leaving the key free to take
		// a different commitment with no approval naming it.
		key := keyOf("stale reset")
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now))

		storedK, err := storedKeyOf(key)
		require.NoError(t, err)
		before, err := store.backend.record(ctx, storedK)
		require.NoError(t, err)

		// The second reset reads the record, and everything else
		// happens before it reaches its delete.
		stale := &UniqueCommitments{Service: store.Service, backend: &staleAfterRead{
			uniqueCommitmentBackend: store.backend,
			after: func() {
				assert.NoError(t, resetApproved(ctx, store, key, UniqueCommitmentReset{
					ApprovedBy: "operator", EvidenceRef: "case-stale-reset-1", At: now,
				}), "the first reset removes the commitment it read")
				// The holder comes back with the same commitment, and
				// this is a new record of a new issuance.
				assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now))
				after, err := store.backend.record(ctx, storedK)
				assert.NoError(t, err)
				assert.NotEqual(t, before.Generation, after.Generation, "a row stored where none was is a new record")
			},
		}}

		assert.ErrorIs(t, stale.Reset(ctx, key, UniqueCommitmentReset{
			ApprovedBy: "operator", EvidenceRef: "case-stale-reset-2", At: now, RecordToken: before.Generation,
		}), ErrNoDocuments, "an approval read before the reissuance must not remove the reissuance's record")

		_, findErr := store.Find(ctx, key)
		assert.NoError(t, findErr, "the reissued commitment must still be on record")
		var conflict *UniqueCommitmentConflict
		assert.ErrorAs(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now), &conflict,
			"and the key must still refuse a different commitment")
	})

	t.Run("an approval read before another reset is refused, not applied to the new record", func(t *testing.T) {
		// The operator's own window: they look a record up, somebody
		// else resets it, a wallet registers a new commitment, and only
		// then do they send the reset. Naming the key alone, the stale
		// form deleted the new record and reported success. The approval
		// carries the token the lookup gave it, so it can only remove
		// the record it was read from.
		key := keyOf("stale operator form")
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now))

		read, err := store.Find(ctx, key)
		require.NoError(t, err)
		require.NotEmpty(t, read.Token, "a lookup must name the record it found")

		require.NoError(t, resetApproved(ctx, store, key, UniqueCommitmentReset{
			ApprovedBy: "other operator", EvidenceRef: "case-stale-form-1", At: now,
		}))
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now),
			"the holder comes back and a new record is stored")

		assert.ErrorIs(t, store.Reset(ctx, key, UniqueCommitmentReset{
			ApprovedBy: "operator", EvidenceRef: "case-stale-form-2", At: now, RecordToken: read.Token,
		}), ErrResetRecordReplaced, "an approval for a record the key no longer holds must be refused")

		_, findErr := store.Find(ctx, key)
		assert.NoError(t, findErr, "the record nobody approved removing must still be there")
	})

	t.Run("a row stored again after a reset is a new record", func(t *testing.T) {
		// A reservation whose row a reset removes stores it again, and
		// the row that goes back is a NEW record: a credential is issued
		// against it that nobody has approved removing. Re-inserting the
		// reservation's own row verbatim gave the restored record the
		// identity of the one that was reset, so an approval read before
		// the reset could still delete it.
		removed, other := keyOf("restored after a reset"), keyOf("stored beside it")
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{removed, first}}, now))

		read, err := store.Find(ctx, removed)
		require.NoError(t, err)

		during := func() {
			assert.NoError(t, resetApproved(ctx, store, removed, UniqueCommitmentReset{
				ApprovedBy: "operator", EvidenceRef: "case-restored", At: now,
			}))
		}
		require.NoError(t, reserveAndKeep(ctx, interleaved(t, store, other, during),
			[]UniqueCommitment{{removed, first}, {other, first}}, now))

		restored, err := store.Find(ctx, removed)
		require.NoError(t, err, "the keep stores the removed row again")
		assert.NotEqual(t, read.Token, restored.Token, "the row stored again is a new record, not the one that was reset")

		assert.ErrorIs(t, store.Reset(ctx, removed, UniqueCommitmentReset{
			ApprovedBy: "operator", EvidenceRef: "case-restored-2", At: now, RecordToken: read.Token,
		}), ErrResetRecordReplaced, "the approval for the reset record must not reach the restored one")

		_, findErr := store.Find(ctx, removed)
		assert.NoError(t, findErr, "the restored record stays")
	})

	t.Run("a rollback that fails is reported as the failure it is", func(t *testing.T) {
		// A keep that finds a conflict on its confirming read rolls back
		// what it had made permanent, and the rollback can fail.
		// Wrapping the CONFLICT there made the answer an ordinary
		// conflict: the caller classified it as "another commitment is
		// on record" and threw the database error away, while the rows
		// this call made permanent stayed permanent - the release that
		// follows removes a row by its releasable_by, which is exactly
		// what the rollback failed to put back.
		key := keyOf("rollback fails")
		replace := func() {
			assert.NoError(t, resetApproved(ctx, store, key, UniqueCommitmentReset{
				ApprovedBy: "operator", EvidenceRef: "case-rollback-fails", At: now,
			}))
			assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now))
		}
		require.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now))

		faulty := &UniqueCommitments{Service: store.Service, backend: &unrearmable{
			uniqueCommitmentBackend: &resetAfterKeep{uniqueCommitmentBackend: store.backend, during: replace},
		}}
		err := reserveAndKeep(ctx, faulty, []UniqueCommitment{{key, first}}, now)
		require.Error(t, err)

		assert.ErrorIs(t, err, errCannotRearm, "the database failure must reach the caller")
		var conflict *UniqueCommitmentConflict
		assert.False(t, errors.As(err, &conflict),
			"a rollback that failed is not an ordinary conflict, and answering it as one hides rows nothing can remove")
		assert.Contains(t, err.Error(), "commitment", "and the reason it was rolling back is still in the message")
	})

	t.Run("a reset replaces a row between the keep and the confirmation", func(t *testing.T) {
		key := keyOf("reset mid-keep")
		reset := func() {
			assert.NoError(t, resetApproved(ctx, store, key, UniqueCommitmentReset{
				ApprovedBy: "operator", EvidenceRef: "case-reset-mid-keep", At: now,
			}))
			assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now),
				"the reset lets another commitment take the row")
		}
		faulty := &UniqueCommitments{Service: store.Service, backend: &resetAfterKeep{uniqueCommitmentBackend: store.backend, during: reset}}

		err := reserveAndKeep(ctx, faulty, []UniqueCommitment{{key, first}}, now)
		require.Error(t, err, "a row that no longer holds this commitment must refuse the keep")

		// The row the reset put there is untouched - the refusal removes
		// only what this call put in - and it is the one that stands:
		// the commitment accepted after the reset is still accepted, and
		// the one whose keep failed is now the conflicting one.
		_, findErr := store.Find(ctx, key)
		require.NoError(t, findErr, "the commitment accepted after the reset stays")
		assert.NoError(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, second}}, now),
			"the commitment accepted after the reset is still the one on record")
		var conflict *UniqueCommitmentConflict
		assert.ErrorAs(t, reserveAndKeep(ctx, store, []UniqueCommitment{{key, first}}, now), &conflict,
			"the commitment whose keep failed must not have taken the row")
	})
}

// errRecordUnreadable is the failure of unreadableAfterKeep.
var errRecordUnreadable = errors.New("the record could not be read")

// unreadableAfterKeep lets the keep clear the rows and then fails the read
// that would confirm them.
type unreadableAfterKeep struct {
	uniqueCommitmentBackend
	kept bool
}

func (b *unreadableAfterKeep) keepCommitments(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	if err := b.uniqueCommitmentBackend.keepCommitments(ctx, rows, call); err != nil {
		return err
	}
	b.kept = true
	return nil
}

func (b *unreadableAfterKeep) record(ctx context.Context, key storedKey) (uniqueCommitmentRow, error) {
	if b.kept {
		return uniqueCommitmentRow{}, errRecordUnreadable
	}
	return b.uniqueCommitmentBackend.record(ctx, key)
}

// keptThenUnreadable lets THIS call's keep claim the rows, runs between
// once - which is where another reservation keeps the same commitment and
// issues against it - and then fails the read that would confirm them.
type keptThenUnreadable struct {
	uniqueCommitmentBackend
	between func()
	kept    bool
}

func (b *keptThenUnreadable) keepCommitments(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	if err := b.uniqueCommitmentBackend.keepCommitments(ctx, rows, call); err != nil {
		return err
	}
	if !b.kept {
		b.kept = true
		if between := b.between; between != nil {
			between()
		}
	}
	return nil
}

func (b *keptThenUnreadable) record(ctx context.Context, key storedKey) (uniqueCommitmentRow, error) {
	if b.kept {
		return uniqueCommitmentRow{}, errRecordUnreadable
	}
	return b.uniqueCommitmentBackend.record(ctx, key)
}

// resetAfterKeep lets the keep clear the rows and then runs during once,
// before the read that would confirm them.
type resetAfterKeep struct {
	uniqueCommitmentBackend
	during func()
	kept   bool
}

func (b *resetAfterKeep) keepCommitments(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	if err := b.uniqueCommitmentBackend.keepCommitments(ctx, rows, call); err != nil {
		return err
	}
	if !b.kept {
		b.kept = true
		if during := b.during; during != nil {
			during()
		}
	}
	return nil
}

// errKeepFailed is the failure of failedKeepBackend.
var errKeepFailed = errors.New("the keep failed")

// failedKeepBackend fails each keep.
type failedKeepBackend struct{ uniqueCommitmentBackend }

func (failedKeepBackend) keepCommitments(context.Context, []uniqueCommitmentRow, string) error {
	return errKeepFailed
}

// interleavedBackend runs during once, before the first insert or delete of
// a commitment on key.
type interleavedBackend struct {
	uniqueCommitmentBackend
	key    storedKey
	during func()
}

func (b *interleavedBackend) interleave(key storedKey) {
	if during := b.during; during != nil && key == b.key {
		b.during = nil
		during()
	}
}

func (b *interleavedBackend) insertCommitment(ctx context.Context, row uniqueCommitmentRow) error {
	b.interleave(row.key())
	return b.uniqueCommitmentBackend.insertCommitment(ctx, row)
}

func (b *interleavedBackend) deleteCommitment(ctx context.Context, key storedKey, commitment, generation string) (bool, error) {
	b.interleave(key)
	return b.uniqueCommitmentBackend.deleteCommitment(ctx, key, commitment, generation)
}

// interleaved is store with during run at the first write to key.
// resetApproved is what an operator does: look the record up, and reset it
// with the token that lookup returned. A reset is approved for a RECORD,
// so the token is how the approval says which one.
func resetApproved(ctx context.Context, store *UniqueCommitments, key UniqueCommitmentKey, approval UniqueCommitmentReset) error {
	record, err := store.Find(ctx, key)
	if err != nil {
		return err
	}
	approval.RecordToken = record.Token
	return store.Reset(ctx, key, approval)
}

// reserveAndKeep reserves the commitments and keeps them, as an issuance that
// succeeds does.
func reserveAndKeep(ctx context.Context, store *UniqueCommitments, commitments []UniqueCommitment, at time.Time) error {
	reserved, err := store.Reserve(ctx, commitments, at)
	if err != nil {
		return err
	}
	return reserved.Keep(ctx)
}

func interleaved(t *testing.T, store *UniqueCommitments, key UniqueCommitmentKey, during func()) *UniqueCommitments {
	t.Helper()
	k, err := storedKeyOf(key)
	require.NoError(t, err)
	return &UniqueCommitments{Service: store.Service, backend: &interleavedBackend{uniqueCommitmentBackend: store.backend, key: k, during: during}}
}

func TestUniqueCommitmentColl_Mongo(t *testing.T) {
	client, cleanup := startMongoContainerForTest(t)
	defer cleanup()

	store, err := NewUniqueCommitmentColl(t.Context(), newTestServiceWithMongo(t, client))
	require.NoError(t, err)
	testUniqueCommitmentStoreContract(t, store)
}

func TestSQLUniqueCommitmentColl_Postgres(t *testing.T) {
	sqlDB, dialect := sqltest.StartPostgres(t)

	testUniqueCommitmentStoreContract(t, NewSQLUniqueCommitmentColl(newTestService(t), sqlDB, dialect))
}

func TestSQLUniqueCommitmentColl_MariaDB(t *testing.T) {
	sqlDB, dialect := sqltest.StartMariaDB(t)

	testUniqueCommitmentStoreContract(t, NewSQLUniqueCommitmentColl(newTestService(t), sqlDB, dialect))
}

// unreadableKeyAfterKeep fails the confirming read of ONE key once this
// call's keep has claimed its rows, so a keep can fail on a second key
// while a first key holds a row another reservation made permanent.
type unreadableKeyAfterKeep struct {
	uniqueCommitmentBackend
	key  storedKey
	kept bool
}

func (b *unreadableKeyAfterKeep) keepCommitments(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	if err := b.uniqueCommitmentBackend.keepCommitments(ctx, rows, call); err != nil {
		return err
	}
	b.kept = true
	return nil
}

func (b *unreadableKeyAfterKeep) record(ctx context.Context, key storedKey) (uniqueCommitmentRow, error) {
	if b.kept && key == b.key {
		return uniqueCommitmentRow{}, errRecordUnreadable
	}
	return b.uniqueCommitmentBackend.record(ctx, key)
}

// takenBackBeforeDisown runs before once, immediately before the first
// disown: that is the moment the owner of a permanent row can still have
// taken it back.
type takenBackBeforeDisown struct {
	uniqueCommitmentBackend
	before func()
}

func (b *takenBackBeforeDisown) disownCommitment(ctx context.Context, key storedKey, commitment string) error {
	if before := b.before; before != nil {
		b.before = nil
		before()
	}
	return b.uniqueCommitmentBackend.disownCommitment(ctx, key, commitment)
}

// staleAfterRead runs after once, immediately after the first record read
// returns: the caller then carries on with a row that is no longer the one
// the key holds.
type staleAfterRead struct {
	uniqueCommitmentBackend
	after func()
}

func (b *staleAfterRead) record(ctx context.Context, key storedKey) (uniqueCommitmentRow, error) {
	row, err := b.uniqueCommitmentBackend.record(ctx, key)
	if after := b.after; after != nil && err == nil {
		b.after = nil
		after()
	}
	return row, err
}

// errCannotRearm is the failure of unrearmable.
var errCannotRearm = errors.New("the row could not be made releasable again")

// unrearmable lets a keep claim its rows and then fails every rollback,
// which is the ordering a database failure during settlement produces.
type unrearmable struct {
	uniqueCommitmentBackend
}

func (b *unrearmable) rearmCommitment(context.Context, storedKey, string, string) error {
	return errCannotRearm
}
