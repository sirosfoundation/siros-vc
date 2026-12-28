package db

import (
	"context"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/testsupport"
	"github.com/sirosfoundation/siros-vc/internal/testsupport/sqltest"
	"github.com/sirosfoundation/siros-vc/internal/testsupport/tracertest"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/creasty/defaults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// retentionCfg is a configuration whose datastore default is the given
// expression.
func retentionCfg(retention string) *model.Cfg {
	return &model.Cfg{APIGW: &model.APIGW{DataSources: model.DataSources{
		Datastore: model.DatastoreConfig{Retention: retention},
	}}}
}

// testDatastoreRetentionContract pins what a retention expression does to a
// stored document, for whichever backend newStore builds.
//
// Run against Postgres, MariaDB and MongoDB from one place. A retention
// honoured by two backends out of three is an issuer that deletes documents
// depending on how it happens to be deployed, which is the kind of
// difference nobody discovers until the data is gone.
func testDatastoreRetentionContract(t *testing.T, newStore func(retention string) DatastoreStore) {
	t.Helper()
	ctx := t.Context()

	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(72 * time.Hour)

	t.Run("indefinite leaves a document with no deadline", func(t *testing.T) {
		store := newStore("indefinite")
		doc := mkDoc("RET-IND", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "1"})
		doc.Meta.ValidNotAfter = &past
		require.NoError(t, store.Save(ctx, doc))

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-IND", "pid", "doc")
		require.NoError(t, err)
		assert.Nil(t, got.Meta.DeleteAfter)

		n, _, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{All: true})
		require.NoError(t, err)
		assert.Zero(t, n, "indefinite retention must never schedule a deletion")
	})

	t.Run("on_expiry schedules deletion at valid_not_after", func(t *testing.T) {
		store := newStore("on_expiry")
		doc := mkDoc("RET-EXP", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "2"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-EXP", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, got.Meta.DeleteAfter)
		assert.WithinDuration(t, future, *got.Meta.DeleteAfter, time.Second)
	})

	t.Run("on_expiry with an offset schedules deletion after valid_not_after", func(t *testing.T) {
		store := newStore("on_expiry+30D")
		doc := mkDoc("RET-EXP-OFF", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "3"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-EXP-OFF", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, got.Meta.DeleteAfter)
		assert.WithinDuration(t, future.AddDate(0, 0, 30), *got.Meta.DeleteAfter, time.Second)
	})

	// A deadline a century out is an accepted configuration, so the column
	// has to hold one. MariaDB's TIMESTAMP stops in 2038 (2106 on newer
	// releases), which would turn a legitimate retention policy into a
	// write that fails outright.
	t.Run("a deadline past the end of a TIMESTAMP still round-trips", func(t *testing.T) {
		store := newStore("on_expiry+100Y")
		doc := mkDoc("RET-FAR", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "25"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc), "a century-long retention must be storable")

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-FAR", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, got.Meta.DeleteAfter)
		assert.WithinDuration(t, future.AddDate(100, 0, 0), *got.Meta.DeleteAfter, time.Second)
		assert.Greater(t, got.Meta.DeleteAfter.Year(), 2106,
			"the deadline is past every TIMESTAMP limit, which is the point of the test")
	})

	// Most documents carry no valid_not_after, and the default must leave
	// every one of them exactly where it is.
	t.Run("on_expiry leaves a document with no validity alone", func(t *testing.T) {
		store := newStore("on_expiry")
		doc := mkDoc("RET-UNDATED", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "4"})
		require.NoError(t, store.Save(ctx, doc))

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-UNDATED", "pid", "doc")
		require.NoError(t, err)
		assert.Nil(t, got.Meta.DeleteAfter)
	})

	t.Run("the sweep removes a document whose deadline has passed", func(t *testing.T) {
		store := newStore("on_expiry")
		doc := mkDoc("RET-DUE", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "5"})
		doc.Meta.ValidNotAfter = &past
		require.NoError(t, store.Save(ctx, doc))

		n, _, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{All: true})
		require.NoError(t, err)
		assert.GreaterOrEqual(t, n, int64(1))

		_, err = store.GetByKeyIncludingExpired(ctx, "RET-DUE", "pid", "doc")
		require.Error(t, err, "a swept document is gone")
	})

	t.Run("the sweep leaves a deadline that has not arrived", func(t *testing.T) {
		store := newStore("on_expiry")
		doc := mkDoc("RET-NOTYET", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "6"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		_, _, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{All: true})
		require.NoError(t, err)

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-NOTYET", "pid", "doc")
		require.NoError(t, err)
		assert.Equal(t, "doc", got.Meta.DocumentID)
	})

	// A deadline is stamped when a document is written or issued. Every
	// document already in the datastore when retention is turned on has
	// neither, so without a backfill the setting reaches nothing that was
	// there before it - which is most of the datastore.
	t.Run("the backfill stamps a document that predates the retention setting", func(t *testing.T) {
		before := newStore("indefinite")
		doc := mkDoc("RET-OLD", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "20"})
		doc.Meta.ValidNotAfter = &past
		require.NoError(t, before.Save(ctx, doc))

		stored, err := before.GetByKeyIncludingExpired(ctx, "RET-OLD", "pid", "doc")
		require.NoError(t, err)
		require.Nil(t, stored.Meta.DeleteAfter, "saved under indefinite, so it carries no deadline")

		after := newStore("on_expiry")
		stampedCount, selected, err := after.BackfillDeadlines(ctx, RetentionScopes{All: true}, 100)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, stampedCount, int64(1))
		assert.GreaterOrEqual(t, selected, stampedCount, "a pass never stamps more than it selected")

		stamped, err := after.GetByKeyIncludingExpired(ctx, "RET-OLD", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stamped.Meta.DeleteAfter, "the backfill must reach a document written before retention")

		_, _, err = after.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{All: true})
		require.NoError(t, err)
		_, err = after.GetByKeyIncludingExpired(ctx, "RET-OLD", "pid", "doc")
		require.Error(t, err, "once stamped, the ordinary sweep collects it")
	})

	t.Run("the backfill leaves a document with no validity alone", func(t *testing.T) {
		before := newStore("indefinite")
		doc := mkDoc("RET-OLD-NOVALID", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "21"})
		require.NoError(t, before.Save(ctx, doc))

		after := newStore("on_expiry")
		_, _, err := after.BackfillDeadlines(ctx, RetentionScopes{All: true}, 100)
		require.NoError(t, err)

		stored, err := after.GetByKeyIncludingExpired(ctx, "RET-OLD-NOVALID", "pid", "doc")
		require.NoError(t, err)
		assert.Nil(t, stored.Meta.DeleteAfter, "on_expiry has nothing to measure from without valid_not_after")
	})

	// The backfill reconstructs what was never written down. It must not
	// overwrite what was.
	t.Run("the backfill does not move a deadline that is already set", func(t *testing.T) {
		store := newStore("on_expiry+30D")
		doc := mkDoc("RET-ALREADY", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "22"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-ALREADY", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		original := *stored.Meta.DeleteAfter

		other := newStore("on_expiry")
		_, _, err = other.BackfillDeadlines(ctx, RetentionScopes{All: true}, 100)
		require.NoError(t, err)

		again, err := other.GetByKeyIncludingExpired(ctx, "RET-ALREADY", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, again.Meta.DeleteAfter)
		assert.WithinDuration(t, original, *again.Meta.DeleteAfter, time.Second,
			"a deadline already stamped is not recomputed by the backfill")
	})

	// The datastore default reaches scopes the configuration never names -
	// a scope configured once and removed still has documents - so the
	// backfill covers everything and names the exceptions. A scope whose
	// own retention carries no on_expiry rule is one of them.
	t.Run("the backfill skips a scope named as an exception", func(t *testing.T) {
		before := newStore("indefinite")
		doc := mkDoc("RET-EXCEPT", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "23"})
		doc.Meta.ValidNotAfter = &past
		require.NoError(t, before.Save(ctx, doc))

		after := newStore("on_expiry")
		_, _, err := after.BackfillDeadlines(ctx, RetentionScopes{All: true, Except: []string{"pid"}}, 100)
		require.NoError(t, err)

		stored, err := after.GetByKeyIncludingExpired(ctx, "RET-EXCEPT", "pid", "doc")
		require.NoError(t, err)
		assert.Nil(t, stored.Meta.DeleteAfter, "an excepted scope keeps its documents unstamped")
	})

	// And the other shape: when the default carries no on_expiry rule,
	// only the scopes that override it with one are covered.
	t.Run("the backfill covers only the scopes it is given", func(t *testing.T) {
		before := newStore("indefinite")
		doc := mkDoc("RET-ONLY", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "24"})
		doc.Meta.ValidNotAfter = &past
		require.NoError(t, before.Save(ctx, doc))

		after := newStore("on_expiry")
		_, _, err := after.BackfillDeadlines(ctx, RetentionScopes{Only: []string{"somewhere-else"}}, 100)
		require.NoError(t, err)

		stored, err := after.GetByKeyIncludingExpired(ctx, "RET-ONLY", "pid", "doc")
		require.NoError(t, err)
		require.Nil(t, stored.Meta.DeleteAfter, "a scope outside the selection is not touched")

		_, _, err = after.BackfillDeadlines(ctx, RetentionScopes{Only: []string{"pid"}}, 100)
		require.NoError(t, err)

		stored, err = after.GetByKeyIncludingExpired(ctx, "RET-ONLY", "pid", "doc")
		require.NoError(t, err)
		assert.NotNil(t, stored.Meta.DeleteAfter, "and is reached once it is named")
	})

	// Shutdown lands mid-pass. Both halves have to report that they
	// stopped rather than carry on against a dead context, because the
	// sweep loop reads the error to decide whether the backlog is drained
	// and a silent zero would read as "nothing left to do".
	t.Run("a cancelled context stops the sweep and the backfill", func(t *testing.T) {
		store := newStore("on_expiry")
		stopped, cancel := context.WithCancel(ctx)
		cancel()

		_, _, err := store.SweepExpired(stopped, time.Now().UTC(), RetentionScopes{All: true})
		require.Error(t, err, "a cancelled sweep is an error, not an empty pass")

		_, _, err = store.BackfillDeadlines(stopped, RetentionScopes{All: true}, 100)
		require.Error(t, err, "a cancelled backfill is an error, not a finished one")

		_, _, err = store.ClearDeadlines(stopped, RetentionScopes{All: true}, 100)
		require.Error(t, err, "a cancelled reconcile is an error, not a finished one")
	})

	t.Run("on_issuance schedules deletion once a credential is issued", func(t *testing.T) {
		store := newStore("on_issuance+7D")
		doc := mkDoc("RET-ISS", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "7"})
		require.NoError(t, store.Save(ctx, doc))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-ISS", "pid", "doc")
		require.NoError(t, err)
		require.Nil(t, stored.Meta.DeleteAfter, "an uncollected document has no issuance deadline")

		issuedAt := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: issuedAt}))

		stored, err = store.GetByKeyIncludingExpired(ctx, "RET-ISS", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, issuedAt.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second)
	})

	// The issuance update is guarded on the document's validity, so that a
	// replacement written between reading the document and stamping it is
	// not given a deadline computed from the content it replaced. A
	// document that carries a validity must still be stamped.
	t.Run("on_issuance schedules a document that carries a validity too", func(t *testing.T) {
		store := newStore("on_issuance+7D")
		doc := mkDoc("RET-ISS-DATED", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "26"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-ISS-DATED", "pid", "doc")
		require.NoError(t, err)
		require.Nil(t, stored.Meta.DeleteAfter, "there is no on_expiry rule to stamp at the write")

		issuedAt := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: issuedAt}))

		stored, err = store.GetByKeyIncludingExpired(ctx, "RET-ISS-DATED", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter, "an unchanged document is stamped at issuance")
		assert.WithinDuration(t, issuedAt.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second)
	})

	// Issue #152 anchors on_issuance to the authorization context being
	// consumed rather than to the first credential response, because the
	// same context serves the rest of a batch and the refresh-token path.
	// The horizon is that requirement as a floor under the deadline.
	t.Run("an issuance deadline is never earlier than the context horizon", func(t *testing.T) {
		store := newStore("on_issuance")
		doc := mkDoc("RET-HORIZON", "horizon-scope", "doc", []string{"ret-id"}, map[string]any{"n": "27"})
		require.NoError(t, store.Save(ctx, doc))

		horizon := time.Now().UTC().Add(15 * time.Minute)
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: time.Now().UTC(), Horizon: horizon}))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-HORIZON", "horizon-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, horizon, *stored.Meta.DeleteAfter, time.Second,
			"a bare on_issuance must not delete the document while the context can still issue from it")

		n, _, err := store.SweepExpired(ctx, time.Now().UTC().Add(time.Second), RetentionScopes{Only: []string{"horizon-scope"}})
		require.NoError(t, err)
		assert.Zero(t, n, "the document is still needed by the context that issued from it")

		_, err = store.GetByKeyIncludingExpired(ctx, "RET-HORIZON", "horizon-scope", "doc")
		require.NoError(t, err)
	})

	// Two issuances of one document read and write separately, so the
	// earlier one can land last.
	// Retention takes the earliest deadline any rule produces, and a save
	// can only see the expiry one. The first issuance is therefore
	// entitled to move the deadline EARLIER, and a guard that only ever
	// let it move later disabled the on_issuance rule outright wherever a
	// scope carried both.
	t.Run("the first issuance shortens an expiry-only deadline", func(t *testing.T) {
		store := newStore("on_issuance+7D, on_expiry+30D")
		doc := mkDoc("RET-SHORTEN", "shorten-scope", "doc", []string{"ret-id"}, map[string]any{"n": "29"})
		validity := time.Now().UTC().Add(72 * time.Hour)
		doc.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Save(ctx, doc))

		saved, err := store.GetByKeyIncludingExpired(ctx, "RET-SHORTEN", "shorten-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, saved.Meta.DeleteAfter)
		require.WithinDuration(t, validity.AddDate(0, 0, 30), *saved.Meta.DeleteAfter, time.Second,
			"the save has no issuance to anchor on, so it stamps the expiry rule")

		at := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: at}))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-SHORTEN", "shorten-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, at.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second,
			"earliest-wins: the issuance rule beats the expiry rule here")
		assert.True(t, stored.Meta.DeleteAfter.Before(*saved.Meta.DeleteAfter),
			"the deadline moved earlier, which is the whole point of the issuance rule")
	})

	// A replacement is new content, so the deadline is recomputed from
	// what the document now holds - including down to nothing. The SQL
	// stores wrote NULL and cleared it; MongoDB merges the new meta over
	// the stored one, so a deadline omitted from the new value was KEPT
	// and the document stayed scheduled for a deletion its own content no
	// longer asked for.
	t.Run("replacing a document clears a deadline its new content does not ask for", func(t *testing.T) {
		store := newStore("on_expiry")
		doc := mkDoc("RET-REPL", "replace-scope", "doc", []string{"ret-id"}, map[string]any{"n": "30"})
		validity := time.Now().UTC().Add(72 * time.Hour)
		doc.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Save(ctx, doc))

		saved, err := store.GetByKeyIncludingExpired(ctx, "RET-REPL", "replace-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, saved.Meta.DeleteAfter, "the saved document carries the expiry deadline")

		replacement := mkDoc("RET-REPL", "replace-scope", "doc", []string{"ret-id"}, map[string]any{"n": "31"})
		replacement.Meta.ValidNotAfter = nil
		require.NoError(t, store.Replace(ctx, replacement))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-REPL", "replace-scope", "doc")
		require.NoError(t, err)
		assert.Nil(t, stored.Meta.DeleteAfter,
			"the replacement has no validity, so nothing produces a deadline for it")
	})

	// The stamp that orders issuances goes with the deadline it ordered.
	// Left behind, it would make the replacement's first issuance look
	// like a late-landing duplicate of the previous content's and refuse
	// it, so the new content would never get an issuance deadline at all.
	t.Run("replacing a document clears the issuance stamp", func(t *testing.T) {
		// Both rules and a validity, so the replacement is left holding
		// the expiry deadline rather than none: a document with no
		// deadline at all could take the new issuance whether or not
		// the stamp survived, and would prove nothing.
		store := newStore("on_issuance+7D, on_expiry+30D")
		validity := time.Now().UTC().Add(72 * time.Hour)
		doc := mkDoc("RET-REPL-ISS", "replace-issued-scope", "doc", []string{"ret-id"}, map[string]any{"n": "32"})
		doc.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Save(ctx, doc))

		late := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: late}))

		replacement := mkDoc("RET-REPL-ISS", "replace-issued-scope", "doc", []string{"ret-id"}, map[string]any{"n": "33"})
		replacement.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Replace(ctx, replacement))

		reset, err := store.GetByKeyIncludingExpired(ctx, "RET-REPL-ISS", "replace-issued-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, reset.Meta.DeleteAfter)
		require.WithinDuration(t, validity.AddDate(0, 0, 30), *reset.Meta.DeleteAfter, time.Second,
			"the replacement is back on the expiry-only deadline")

		// Shortening the deadline is something only a document that has
		// never been issued may do, so this is applied if and only if
		// the replacement cleared the old content's stamp.
		at := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, replacement.Meta, Issuance{At: at}))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-REPL-ISS", "replace-issued-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, at.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second,
			"the replacement's own first issuance must be applied")
	})

	// The deadline is a promise to a live authorization context, and two
	// contexts can hold one document. The later issuance is not
	// automatically the one that decides.
	t.Run("a later issuance does not pull deletion in front of an earlier horizon", func(t *testing.T) {
		store := newStore("on_issuance")
		doc := mkDoc("RET-TWOCTX", "twoctx-scope", "doc", []string{"ret-id"}, map[string]any{"n": "34"})
		require.NoError(t, store.Save(ctx, doc))

		first := time.Now().UTC()
		far := first.Add(15 * time.Minute)
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: first, Horizon: far}))

		// A second context, opened a minute later but expiring sooner.
		near := first.Add(5 * time.Minute)
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: first.Add(time.Minute), Horizon: near}),
			"a shorter-lived context is not an error, its deadline is simply not the one kept")

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-TWOCTX", "twoctx-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, far, *stored.Meta.DeleteAfter, time.Second,
			"the first context can still issue until its own horizon")

		n, _, err := store.SweepExpired(ctx, near.Add(time.Second), RetentionScopes{Only: []string{"twoctx-scope"}})
		require.NoError(t, err)
		assert.Zero(t, n, "deleting here would break the promise made to the first context")
	})

	// MarkIssued promises to do nothing when the scope has no
	// on_issuance rule. Recomputing the expiry deadline on a credential
	// response would rewrite a stamp the backfill deliberately
	// preserves: shortening "on_expiry+30D" to "on_expiry" would pull
	// issued documents forward thirty days one response at a time,
	// while documents nobody issued kept what they were given.
	t.Run("an issuance leaves a scope with no issuance rule alone", func(t *testing.T) {
		store := newStore("on_expiry+30D")
		doc := mkDoc("RET-NOISS", "noiss-scope", "doc", []string{"ret-id"}, map[string]any{"n": "35"})
		validity := time.Now().UTC().Add(72 * time.Hour)
		doc.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Save(ctx, doc))

		saved, err := store.GetByKeyIncludingExpired(ctx, "RET-NOISS", "noiss-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, saved.Meta.DeleteAfter)

		// The offset the configuration carried when the document was
		// stamped is gone; only an on_issuance rule may restamp.
		shortened := newStore("on_expiry")
		require.NoError(t, shortened.MarkIssued(ctx, doc.Meta, Issuance{At: time.Now().UTC()}))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-NOISS", "noiss-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, *saved.Meta.DeleteAfter, *stored.Meta.DeleteAfter, time.Second,
			"a credential response must not restamp a scope that has no issuance rule")
	})

	t.Run("an earlier issuance does not pull a later deadline back", func(t *testing.T) {
		store := newStore("on_issuance+7D")
		doc := mkDoc("RET-ORDER", "order-scope", "doc", []string{"ret-id"}, map[string]any{"n": "28"})
		require.NoError(t, store.Save(ctx, doc))

		later := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: later}))
		earlier := later.Add(-2 * time.Hour)
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: earlier}),
			"an out-of-order issuance is not an error, it is simply not applied")

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-ORDER", "order-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, later.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second,
			"the deadline only ever moves later")
	})

	// A scope moved to "indefinite" keeps documents that were stamped
	// while it still had a rule. The sweep refuses them by selection, and
	// the reconcile pass takes the deadlines off.
	t.Run("the sweep leaves a scope it is not given", func(t *testing.T) {
		store := newStore("on_expiry")
		due := time.Now().UTC().Add(-time.Hour)
		kept := mkDoc("RET-KEEP", "keep-scope", "doc", []string{"ret-id"}, map[string]any{"n": "29"})
		kept.Meta.ValidNotAfter = &due
		require.NoError(t, store.Save(ctx, kept))

		// The count is not the assertion: this store is shared with the
		// other cases, so a sweep over everything else may well take
		// their documents. What must hold is that this one survives.
		_, _, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{All: true, Except: []string{"keep-scope"}})
		require.NoError(t, err)

		_, err = store.GetByKeyIncludingExpired(ctx, "RET-KEEP", "keep-scope", "doc")
		require.NoError(t, err, "a scope kept indefinitely is never swept")

		// Non-vacuous: the same document goes the moment its scope is
		// in the selection.
		n, _, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{Only: []string{"keep-scope"}})
		require.NoError(t, err)
		assert.Equal(t, int64(1), n)
		_, err = store.GetByKeyIncludingExpired(ctx, "RET-KEEP", "keep-scope", "doc")
		require.Error(t, err)
	})

	t.Run("an empty scope selection sweeps nothing", func(t *testing.T) {
		store := newStore("on_expiry")
		due := time.Now().UTC().Add(-time.Hour)
		doc := mkDoc("RET-NOSEL", "nosel-scope", "doc", []string{"ret-id"}, map[string]any{"n": "30"})
		doc.Meta.ValidNotAfter = &due
		require.NoError(t, store.Save(ctx, doc))

		n, _, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{})
		require.NoError(t, err)
		assert.Zero(t, n, "no scope to sweep must not read as every scope")

		_, err = store.GetByKeyIncludingExpired(ctx, "RET-NOSEL", "nosel-scope", "doc")
		require.NoError(t, err)
	})

	// Only the selection says whether there is more to do. Two replicas
	// select the same due documents and delete roughly half each, so a
	// backend that reported only its deletions would stop the drain with
	// the rest still due.
	t.Run("the sweep reports what it selected, not only what it deleted", func(t *testing.T) {
		store := newStore("on_expiry")
		due := time.Now().UTC().Add(-time.Hour)
		for _, id := range []string{"a", "b", "c"} {
			doc := mkDoc("RET-SEL", "select-scope", id, []string{"ret-id-" + id}, map[string]any{"n": "35"})
			doc.Meta.ValidNotAfter = &due
			require.NoError(t, store.Save(ctx, doc))
		}

		deleted, selected, err := store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{Only: []string{"select-scope"}})
		require.NoError(t, err)
		assert.Equal(t, int64(3), deleted)
		assert.Equal(t, int64(3), selected, "the selection is reported, and is what the drain reads")

		deleted, selected, err = store.SweepExpired(ctx, time.Now().UTC(), RetentionScopes{Only: []string{"select-scope"}})
		require.NoError(t, err)
		assert.Zero(t, deleted)
		assert.Zero(t, selected, "nothing due selects nothing")
	})

	t.Run("clearing withdraws the deadline from the scopes it is given", func(t *testing.T) {
		store := newStore("on_expiry+30D")
		cleared := mkDoc("RET-CLEAR", "clear-scope", "doc", []string{"ret-id"}, map[string]any{"n": "31"})
		cleared.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, cleared))
		untouched := mkDoc("RET-CLEAR", "clear-other-scope", "doc", []string{"ret-id-2"}, map[string]any{"n": "32"})
		untouched.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, untouched))

		n, selected, err := store.ClearDeadlines(ctx, RetentionScopes{Only: []string{"clear-scope"}}, 100)
		require.NoError(t, err)
		assert.Equal(t, int64(1), n, "only the selected scope is cleared")
		assert.Equal(t, int64(1), selected)

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-CLEAR", "clear-scope", "doc")
		require.NoError(t, err)
		assert.Nil(t, got.Meta.DeleteAfter, "the deadline is withdrawn")

		other, err := store.GetByKeyIncludingExpired(ctx, "RET-CLEAR", "clear-other-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, other.Meta.DeleteAfter, "a scope that still has a rule keeps its deadline")

		again, _, err := store.ClearDeadlines(ctx, RetentionScopes{Only: []string{"clear-scope"}}, 100)
		require.NoError(t, err)
		assert.Zero(t, again, "clearing is idempotent")
	})

	t.Run("clearing an empty selection touches nothing", func(t *testing.T) {
		store := newStore("on_expiry+30D")
		doc := mkDoc("RET-CLEAR-NONE", "clear-none-scope", "doc", []string{"ret-id"}, map[string]any{"n": "33"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		n, selected, err := store.ClearDeadlines(ctx, RetentionScopes{}, 100)
		require.NoError(t, err)
		assert.Zero(t, n)
		assert.Zero(t, selected)

		got, err := store.GetByKeyIncludingExpired(ctx, "RET-CLEAR-NONE", "clear-none-scope", "doc")
		require.NoError(t, err)
		assert.NotNil(t, got.Meta.DeleteAfter, "no scope to clear must not read as every scope")
	})

	// A scope moved to "indefinite" and later back to a timed policy must
	// behave like one that was never issued. The withdrawal is what ends
	// the promise the deadline made to a context, and a stamp left behind
	// outlives what it describes: the backfill can only reconstruct the
	// expiry half, and that deadline then stands against every later
	// issuance - the on_issuance rule disabled on exactly the documents
	// the round trip touched.
	t.Run("a policy round trip through indefinite leaves the issuance rule working", func(t *testing.T) {
		store := newStore("on_issuance+7D, on_expiry+30D")
		doc := mkDoc("RET-ROUND", "roundtrip-scope", "doc", []string{"ret-id"}, map[string]any{"n": "34"})
		validity := time.Now().UTC().Add(72 * time.Hour)
		doc.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Save(ctx, doc))

		first := time.Now().UTC().Add(-time.Hour)
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: first}))
		issued, err := store.GetByKeyIncludingExpired(ctx, "RET-ROUND", "roundtrip-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, issued.Meta.DeleteAfter)
		require.WithinDuration(t, first.AddDate(0, 0, 7), *issued.Meta.DeleteAfter, time.Second,
			"the issuance rule wins while the scope is timed")

		// The operator moves the scope to "indefinite".
		cleared, _, err := store.ClearDeadlines(ctx, RetentionScopes{Only: []string{"roundtrip-scope"}}, 100)
		require.NoError(t, err)
		require.Equal(t, int64(1), cleared)

		// ...and later back to the timed policy, whose backfill can
		// reconstruct only the expiry half: nothing recorded when the
		// past issuance happened.
		stamped, _, err := store.BackfillDeadlines(ctx, RetentionScopes{Only: []string{"roundtrip-scope"}}, 100)
		require.NoError(t, err)
		require.Equal(t, int64(1), stamped)
		backfilled, err := store.GetByKeyIncludingExpired(ctx, "RET-ROUND", "roundtrip-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, backfilled.Meta.DeleteAfter)
		require.WithinDuration(t, validity.AddDate(0, 0, 30), *backfilled.Meta.DeleteAfter, time.Second,
			"the backfill answers the expiry rule and nothing else")

		at := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: at}))
		after, err := store.GetByKeyIncludingExpired(ctx, "RET-ROUND", "roundtrip-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, after.Meta.DeleteAfter)
		assert.WithinDuration(t, at.AddDate(0, 0, 7), *after.Meta.DeleteAfter, time.Second,
			"the issuance rule still shortens after the round trip")
		assert.True(t, after.Meta.DeleteAfter.Before(*backfilled.Meta.DeleteAfter),
			"a stale issuance stamp would have left the backfilled deadline standing")
	})

	// Fire and forget: the offer is redeemed and the source document goes.
	t.Run("on_issuance with no offset makes the document due at once", func(t *testing.T) {
		store := newStore("on_issuance")
		doc := mkDoc("RET-FIRE", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "8"})
		require.NoError(t, store.Save(ctx, doc))
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: time.Now().UTC()}))

		n, _, err := store.SweepExpired(ctx, time.Now().UTC().Add(time.Second), RetentionScopes{All: true})
		require.NoError(t, err)
		assert.GreaterOrEqual(t, n, int64(1))

		_, err = store.GetByKeyIncludingExpired(ctx, "RET-FIRE", "pid", "doc")
		require.Error(t, err)
	})

	// Earliest wins: a document that expires soon is not kept alive by a
	// longer post-issuance rule.
	t.Run("the earliest of two rules is the one stored", func(t *testing.T) {
		store := newStore("on_issuance+30D, on_expiry+1D")
		soon := time.Now().UTC().Add(2 * time.Hour)
		doc := mkDoc("RET-BOTH", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "9"})
		doc.Meta.ValidNotAfter = &soon
		require.NoError(t, store.Save(ctx, doc))
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: time.Now().UTC()}))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-BOTH", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, soon.AddDate(0, 0, 1), *stored.Meta.DeleteAfter, time.Second,
			"the expiry rule falls first, so it is the deadline")
	})

	// The whole point of the user-facing guarantee: a timed retention
	// schedules a deletion, it does not take the manual one away.
	t.Run("a scheduled document can still be deleted administratively", func(t *testing.T) {
		store := newStore("on_expiry+30D")
		doc := mkDoc("RET-ADMIN", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "10"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-ADMIN", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter, "the document is carrying a deadline")

		require.NoError(t, store.DeleteByKey(ctx, "RET-ADMIN", "pid", "doc"),
			"a deadline in the future must not stand in the way of an operator")
		_, err = store.GetByKeyIncludingExpired(ctx, "RET-ADMIN", "pid", "doc")
		require.Error(t, err)

		// And by the other administrative route, which takes a MetaData.
		other := mkDoc("RET-ADMIN2", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "11"})
		other.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, other))
		require.NoError(t, store.Delete(ctx, other.Meta))
		_, err = store.GetByKeyIncludingExpired(ctx, "RET-ADMIN2", "pid", "doc")
		require.Error(t, err)
	})

	// The case above builds the replacement with mkDoc, so its metadata
	// carries no stamp whatever the store does with it. A caller that
	// fetched the document first, changed it and wrote it back hands
	// Replace a stamp, and the two stores disagreed about it: the SQL
	// statement sets issued_at = NULL explicitly, while the Mongo one
	// serialises the metadata it is given, old stamp included.
	t.Run("a replacement built from the fetched document does not carry its stamp", func(t *testing.T) {
		store := newStore("on_issuance+7D, on_expiry+30D")
		validity := time.Now().UTC().Add(72 * time.Hour)
		doc := mkDoc("RET-REFETCH", "refetch-scope", "doc", []string{"ret-id"}, map[string]any{"n": "40"})
		doc.Meta.ValidNotAfter = &validity
		require.NoError(t, store.Save(ctx, doc))
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, Issuance{At: time.Now().UTC()}))

		fetched, err := store.GetByKeyIncludingExpired(ctx, "RET-REFETCH", "refetch-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, fetched.Meta.IssuedAt, "the issuance must be readable, or this proves nothing")

		// What an edit-and-write-back looks like: the document that
		// goes to Replace is the one that came out of the store.
		fetched.DocumentData = map[string]any{"n": "41"}
		require.NoError(t, store.Replace(ctx, fetched))

		reset, err := store.GetByKeyIncludingExpired(ctx, "RET-REFETCH", "refetch-scope", "doc")
		require.NoError(t, err)
		assert.Nil(t, reset.Meta.IssuedAt, "the replacement is not the content that was issued")
		require.NotNil(t, reset.Meta.DeleteAfter)
		require.WithinDuration(t, validity.AddDate(0, 0, 30), *reset.Meta.DeleteAfter, time.Second,
			"the replacement is back on the expiry-only deadline")

		// Only a document that has never been issued may have its
		// deadline shortened, so this lands if and only if the stamp
		// went with the content.
		at := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, reset.Meta, Issuance{At: at}))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-REFETCH", "refetch-scope", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, at.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second,
			"the replacement's own first issuance must be applied")
	})

	// Asked of a document that is not there, so the read is the whole
	// observable: a store that loads before consulting the policy fails,
	// and one that consults it first has nothing to do and says so.
	// Under the default - on_expiry - this read is on every successful
	// credential response.
	t.Run("an issuance reads nothing when no rule can use it", func(t *testing.T) {
		missing := &model.MetaData{
			AuthenticSource: "RET-NOREAD",
			Scope:           "noread-scope",
			DocumentID:      "not-in-the-datastore",
		}
		at := time.Now().UTC()

		assert.NoError(t, newStore("on_expiry+30D").MarkIssued(ctx, missing, Issuance{At: at}),
			"on_expiry has no issuance rule, so there is nothing to read the document for")
		assert.NoError(t, newStore("indefinite").MarkIssued(ctx, missing, Issuance{At: at}),
			"indefinite schedules nothing at all")

		// The counterpart, so the two cases above cannot pass by the
		// store simply never reading.
		assert.Error(t, newStore("on_issuance+7D").MarkIssued(ctx, missing, Issuance{At: at}),
			"an issuance rule has to read the document, and this one is not there")
	})

	// A replaced document is new content, so its deadline follows what it
	// now holds rather than what it used to.
	t.Run("replacing a document recomputes its deadline", func(t *testing.T) {
		store := newStore("on_expiry")
		doc := mkDoc("RET-REPL", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "12"})
		doc.Meta.ValidNotAfter = &future
		require.NoError(t, store.Save(ctx, doc))

		later := future.Add(48 * time.Hour)
		replacement := mkDoc("RET-REPL", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "12b"})
		replacement.Meta.ValidNotAfter = &later
		require.NoError(t, store.Replace(ctx, replacement))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-REPL", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, later, *stored.Meta.DeleteAfter, time.Second)
	})
}

func TestDatastoreRetention_Postgres(t *testing.T) {
	sqlDB, dialect := sqltest.StartPostgres(t)

	// The sweep's index is partial on "delete_after IS NOT NULL", which
	// is exactly the rows the backfill does not want. Without one of its
	// own the backfill's "delete_after IS NULL ... ORDER BY
	// valid_not_after" is a sequential scan and a sort of the whole
	// unstamped backlog, once per 500-row batch.
	t.Run("the backfill's candidates are indexed", func(t *testing.T) {
		var def string
		require.NoError(t, sqlDB.QueryRowContext(t.Context(),
			`SELECT indexdef FROM pg_indexes WHERE tablename = 'datastore' AND indexname = 'datastore_backfill_pending'`,
		).Scan(&def), "migration 000012 must create the backfill index")
		assert.Contains(t, def, "valid_not_after", "the backfill's ORDER BY must be the index's key")
		assert.Contains(t, def, "delete_after IS NULL", "and it must be partial on the rows the backfill selects")
	})

	testDatastoreRetentionContract(t, func(retention string) DatastoreStore {
		svc := newTestService(t)
		svc.cfg = retentionCfg(retention)
		return NewSQLDatastoreColl(svc, sqlDB, dialect)
	})
}

func TestDatastoreRetention_MariaDB(t *testing.T) {
	sqlDB, dialect := sqltest.StartMariaDB(t)

	// MariaDB has no partial index, so the sweep and the backfill share
	// one: delete_after leads for the sweep, valid_not_after follows so
	// the backfill reads its batch in order instead of filesorting the
	// whole unstamped backlog for each one.
	t.Run("the backfill's candidates are indexed", func(t *testing.T) {
		rows, err := sqlDB.QueryContext(t.Context(),
			`SELECT COLUMN_NAME FROM information_schema.STATISTICS
			 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'datastore'
			   AND INDEX_NAME = 'datastore_delete_after'
			 ORDER BY SEQ_IN_INDEX`)
		require.NoError(t, err)
		defer rows.Close()

		var cols []string
		for rows.Next() {
			var col string
			require.NoError(t, rows.Scan(&col))
			cols = append(cols, col)
		}
		require.NoError(t, rows.Err())
		assert.Equal(t, []string{"delete_after", "valid_not_after"}, cols,
			"the order is the point: the sweep seeks on the first key, the backfill reads the second in order")
	})

	testDatastoreRetentionContract(t, func(retention string) DatastoreStore {
		svc := newTestService(t)
		svc.cfg = retentionCfg(retention)
		return NewSQLDatastoreColl(svc, sqlDB, dialect)
	})
}

func TestDatastoreRetention_Mongo(t *testing.T) {
	client, cleanup := startMongoContainerForTest(t)
	defer cleanup()

	// The same two keys as the SQL stores carry, for the same reason:
	// the sweep seeks on the deadline, the backfill reads the documents
	// that have none in validity order. Without the second key that sort
	// has no index behind it and each batch sorts the backlog again.
	t.Run("the backfill's candidates are indexed", func(t *testing.T) {
		var mongoCfg model.Mongo
		require.NoError(t, defaults.Set(&mongoCfg))
		log := testsupport.TestLogger(t)
		store := &DatastoreColl{
			Service: &Service{
				MongoClient: client,
				cfg:         retentionCfg("on_expiry"),
				tracer:      tracertest.New(t, nil, log, "apigw-db-retention-index-test"),
				log:         log,
			},
			Coll: client.Database(mongoCfg.APIGWDatabaseName).Collection("datastore"),
			log:  log,
		}
		require.NoError(t, store.createIndex(t.Context()))

		cursor, err := store.Coll.Indexes().List(t.Context())
		require.NoError(t, err)
		var indexes []struct {
			Name string   `bson:"name"`
			Key  bson.Raw `bson:"key"`
		}
		require.NoError(t, cursor.All(t.Context(), &indexes))

		var keys []string
		found := false
		for _, idx := range indexes {
			if idx.Name != "datastore_delete_after" {
				continue
			}
			found = true
			elems, err := idx.Key.Elements()
			require.NoError(t, err)
			for _, e := range elems {
				keys = append(keys, e.Key())
			}
		}
		require.True(t, found, "createIndex must still declare the deadline index")
		assert.Equal(t, []string{"meta.delete_after", "meta.valid_not_after"}, keys,
			"the order is the point: the sweep seeks on the first key, the backfill reads the second in order")
	})

	testDatastoreRetentionContract(t, func(retention string) DatastoreStore {
		var mongoCfg model.Mongo
		require.NoError(t, defaults.Set(&mongoCfg))
		cfg := retentionCfg(retention)
		cfg.Common = &model.Common{Mongo: mongoCfg}

		log := testsupport.TestLogger(t)
		svc := &Service{
			MongoClient: client,
			cfg:         cfg,
			tracer:      tracertest.New(t, nil, log, "apigw-db-retention-test"),
			log:         log,
		}
		store := &DatastoreColl{
			Service: svc,
			Coll:    client.Database(mongoCfg.APIGWDatabaseName).Collection("datastore"),
			log:     log,
		}
		require.NoError(t, store.createIndex(t.Context()))
		return store
	})
}
