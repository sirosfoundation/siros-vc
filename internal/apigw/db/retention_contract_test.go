package db

import (
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/testsupport"
	"github.com/sirosfoundation/siros-vc/internal/testsupport/sqltest"
	"github.com/sirosfoundation/siros-vc/internal/testsupport/tracertest"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/creasty/defaults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

		n, err := store.SweepExpired(ctx, time.Now().UTC())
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

		n, err := store.SweepExpired(ctx, time.Now().UTC())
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

		_, err := store.SweepExpired(ctx, time.Now().UTC())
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
		n, err := after.BackfillDeadlines(ctx, []string{"pid"}, 100)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, n, int64(1))

		stamped, err := after.GetByKeyIncludingExpired(ctx, "RET-OLD", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stamped.Meta.DeleteAfter, "the backfill must reach a document written before retention")

		_, err = after.SweepExpired(ctx, time.Now().UTC())
		require.NoError(t, err)
		_, err = after.GetByKeyIncludingExpired(ctx, "RET-OLD", "pid", "doc")
		require.Error(t, err, "once stamped, the ordinary sweep collects it")
	})

	t.Run("the backfill leaves a document with no validity alone", func(t *testing.T) {
		before := newStore("indefinite")
		doc := mkDoc("RET-OLD-NOVALID", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "21"})
		require.NoError(t, before.Save(ctx, doc))

		after := newStore("on_expiry")
		_, err := after.BackfillDeadlines(ctx, []string{"pid"}, 100)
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
		_, err = other.BackfillDeadlines(ctx, []string{"pid"}, 100)
		require.NoError(t, err)

		again, err := other.GetByKeyIncludingExpired(ctx, "RET-ALREADY", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, again.Meta.DeleteAfter)
		assert.WithinDuration(t, original, *again.Meta.DeleteAfter, time.Second,
			"a deadline already stamped is not recomputed by the backfill")
	})

	t.Run("on_issuance schedules deletion once a credential is issued", func(t *testing.T) {
		store := newStore("on_issuance+7D")
		doc := mkDoc("RET-ISS", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "7"})
		require.NoError(t, store.Save(ctx, doc))

		stored, err := store.GetByKeyIncludingExpired(ctx, "RET-ISS", "pid", "doc")
		require.NoError(t, err)
		require.Nil(t, stored.Meta.DeleteAfter, "an uncollected document has no issuance deadline")

		issuedAt := time.Now().UTC()
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, issuedAt))

		stored, err = store.GetByKeyIncludingExpired(ctx, "RET-ISS", "pid", "doc")
		require.NoError(t, err)
		require.NotNil(t, stored.Meta.DeleteAfter)
		assert.WithinDuration(t, issuedAt.AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Second)
	})

	// Fire and forget: the offer is redeemed and the source document goes.
	t.Run("on_issuance with no offset makes the document due at once", func(t *testing.T) {
		store := newStore("on_issuance")
		doc := mkDoc("RET-FIRE", "pid", "doc", []string{"ret-id"}, map[string]any{"n": "8"})
		require.NoError(t, store.Save(ctx, doc))
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, time.Now().UTC()))

		n, err := store.SweepExpired(ctx, time.Now().UTC().Add(time.Second))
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
		require.NoError(t, store.MarkIssued(ctx, doc.Meta, time.Now().UTC()))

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

	testDatastoreRetentionContract(t, func(retention string) DatastoreStore {
		svc := newTestService(t)
		svc.cfg = retentionCfg(retention)
		return NewSQLDatastoreColl(svc, sqlDB, dialect)
	})
}

func TestDatastoreRetention_MariaDB(t *testing.T) {
	sqlDB, dialect := sqltest.StartMariaDB(t)

	testDatastoreRetentionContract(t, func(retention string) DatastoreStore {
		svc := newTestService(t)
		svc.cfg = retentionCfg(retention)
		return NewSQLDatastoreColl(svc, sqlDB, dialect)
	})
}

func TestDatastoreRetention_Mongo(t *testing.T) {
	client, cleanup := startMongoContainerForTest(t)
	defer cleanup()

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
