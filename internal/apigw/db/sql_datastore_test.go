package db

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/internal/httphelpers"
	"github.com/sirosfoundation/siros-vc/internal/resourcereach"
	"github.com/sirosfoundation/siros-vc/internal/testsupport/sqltest"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/sqlstore"

	"github.com/jmoiron/sqlx"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mkDoc(authenticSource, scope, documentID string, identityIDs []string, data map[string]any) *model.CompleteDocument {
	return &model.CompleteDocument{
		Meta: &model.MetaData{
			AuthenticSource: authenticSource,
			Scope:           scope,
			DocumentID:      documentID,
		},
		IdentityMappingIDs: identityIDs,
		DocumentData:       data,
	}
}

func testDatastoreStoreContract(t *testing.T, store DatastoreStore) {
	t.Helper()
	ctx := t.Context()

	count, err := store.Count(ctx)
	require.NoError(t, err)
	assert.Zero(t, count)

	doc1 := mkDoc("SUNET", "pid", "doc-1", []string{"identity-1"}, map[string]any{
		"family_name": "Svensson", "given_name": "Magnus", "email": "magnus@example.com",
	})
	require.NoError(t, store.Save(ctx, doc1))

	count, err = store.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// Get
	got, err := store.Get(ctx, doc1.Meta)
	require.NoError(t, err)
	assert.Equal(t, "SUNET", got.Meta.AuthenticSource)
	gotData, ok := got.DocumentData.(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "Svensson", gotData["family_name"])

	// GetByKey
	full, err := store.GetByKey(ctx, "SUNET", "pid", "doc-1")
	require.NoError(t, err)
	assert.Equal(t, []string{"identity-1"}, full.IdentityMappingIDs)

	// AddIdentity
	require.NoError(t, store.AddIdentity(ctx, &AddIdentityQuery{
		AuthenticSource: "SUNET", Scope: "pid", DocumentID: "doc-1",
		IdentityMappingIDs: []string{"identity-2"},
	}))
	full, err = store.GetByKey(ctx, "SUNET", "pid", "doc-1")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"identity-1", "identity-2"}, full.IdentityMappingIDs)

	// AddIdentity on a nonexistent document.
	err = store.AddIdentity(ctx, &AddIdentityQuery{AuthenticSource: "NOPE", Scope: "x", DocumentID: "y", IdentityMappingIDs: []string{"z"}})
	assert.ErrorIs(t, err, helpers.ErrNoDocumentFound)

	// GetByIdentity
	byIdentity, err := store.GetByIdentity(ctx, "pid", "identity-1")
	require.NoError(t, err)
	require.Contains(t, byIdentity, "SUNET")
	assert.Equal(t, "doc-1", byIdentity["SUNET"].Meta.DocumentID)

	// List
	listed, err := store.List(ctx, &ListQuery{IdentityMappingID: "identity-2", Reach: resourcereach.Everything()})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "doc-1", listed[0].Meta.DocumentID)

	// DeleteIdentity
	require.NoError(t, store.DeleteIdentity(ctx, &DeleteIdentityQuery{
		AuthenticSource: "SUNET", Scope: "pid", DocumentID: "doc-1", AuthenticSourcePersonID: "identity-2",
	}))
	full, err = store.GetByKey(ctx, "SUNET", "pid", "doc-1")
	require.NoError(t, err)
	assert.Equal(t, []string{"identity-1"}, full.IdentityMappingIDs)

	// Second doc for Search/SaveMany/ListAuthenticSources coverage.
	doc2 := mkDoc("OTHER", "ehic", "doc-2", []string{"identity-3"}, map[string]any{"family_name": "Karlsson"})
	doc3 := mkDoc("OTHER", "ehic", "doc-3", []string{"identity-4"}, map[string]any{"family_name": "Nilsson"})
	require.NoError(t, store.SaveMany(ctx, []*model.CompleteDocument{doc2, doc3}))

	count, err = store.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(3), count)

	sources, err := store.ListAuthenticSources(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"OTHER", "SUNET"}, sources)

	// Search by free text across document_data.
	results, err := store.Search(ctx, &SearchDocumentsQuery{Search: "Karlsson", Reach: resourcereach.Everything()})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "doc-2", results[0].Meta.DocumentID)

	// Search by authentic_source filter.
	results, err = store.Search(ctx, &SearchDocumentsQuery{AuthenticSource: "OTHER", Reach: resourcereach.Everything()})
	require.NoError(t, err)
	assert.Len(t, results, 2)

	// Replace takes the request's data and keeps the stored created_at.
	full, err = store.GetByKey(ctx, "SUNET", "pid", "doc-1")
	require.NoError(t, err)
	storedCreatedAt := full.Meta.CreatedAt
	for _, request := range []struct {
		createdAt  time.Time
		familyName string
	}{
		{time.Time{}, "Replaced with zero created_at"},
		{time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC), "Replaced with chosen created_at"},
	} {
		replaced := mkDoc("SUNET", "pid", "doc-1", []string{"identity-9"}, map[string]any{"family_name": request.familyName, "marker": "$meta.scope"})
		replaced.Meta.CreatedAt = request.createdAt
		replaced.Meta.DocumentDataValidationRef = "$meta.scope"
		require.NoError(t, store.Replace(ctx, replaced))
		full, err = store.GetByKey(ctx, "SUNET", "pid", "doc-1")
		require.NoError(t, err)
		assert.Truef(t, full.Meta.CreatedAt.Equal(storedCreatedAt), "created_at: stored %s, read back %s", storedCreatedAt, full.Meta.CreatedAt)
		assert.Equal(t, []string{"identity-9"}, full.IdentityMappingIDs)
		assert.Equal(t, request.familyName, full.DocumentData["family_name"])
		assert.Equal(t, "$meta.scope", full.DocumentData["marker"])
		assert.Equal(t, "$meta.scope", full.Meta.DocumentDataValidationRef)
	}

	// Replace on a nonexistent document is a silent no-op.
	require.NoError(t, store.Replace(ctx, mkDoc("NOPE", "x", "y", []string{"identity-x"}, map[string]any{"family_name": "Ghost"})))

	// Save with duplicate identity mapping IDs must not error - the SQL
	// backend's (authentic_source, scope, document_id, identity_mapping_id)
	// primary key can't represent a literal duplicate row, so it dedupes;
	// Mongo's array field has no such constraint and keeps the duplicate
	// verbatim. Both are acceptable (this only asserts every distinct ID
	// still resolves, not an exact-multiset match) - a caller-supplied
	// duplicate must never turn into a constraint-violation error on one
	// backend but not the other.
	dupDoc := mkDoc("SUNET", "pid", "doc-dup", []string{"dup-1", "dup-1", "dup-2"}, map[string]any{"family_name": "Duplicate"})
	require.NoError(t, store.Save(ctx, dupDoc))
	full, err = store.GetByKey(ctx, "SUNET", "pid", "doc-dup")
	require.NoError(t, err)
	assert.Contains(t, full.IdentityMappingIDs, "dup-1")
	assert.Contains(t, full.IdentityMappingIDs, "dup-2")
	require.NoError(t, store.DeleteByKey(ctx, "SUNET", "pid", "doc-dup"))

	// DeleteByKey
	require.NoError(t, store.DeleteByKey(ctx, "OTHER", "ehic", "doc-3"))
	count, err = store.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)

	err = store.DeleteByKey(ctx, "OTHER", "ehic", "doc-3")
	assert.ErrorIs(t, err, helpers.ErrNoDocumentFound)

	// Delete (silent, no error even if nothing matches).
	require.NoError(t, store.Delete(ctx, &model.MetaData{AuthenticSource: "SUNET", Scope: "pid", DocumentID: "doc-1"}))
	require.NoError(t, store.Delete(ctx, &model.MetaData{AuthenticSource: "GONE", Scope: "x", DocumentID: "y"}))
	count, err = store.Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	testDatastoreExactIdentifiers(t, store)
	testDatastoreReachContract(t, store)
	testDatastoreReturnsPlainValues(t, store)
}

// exactVariants are spellings of "Exact" that a folding collation equates with it.
// Validation refuses "Exáct" as a datastore key on Save and Replace.
var (
	exactASCIIVariants = []string{"exact", "Exact "}
	exactVariants      = append([]string{"Exáct"}, exactASCIIVariants...)
)

// testDatastoreExactIdentifiers requires a variant spelling of any key column to
// name another document on every backend, and search to fold case only. A subject
// allowed one spelling must not reach the document stored under another.
func testDatastoreExactIdentifiers(t *testing.T, store DatastoreStore) {
	t.Helper()
	ctx := t.Context()

	const exact = "Exact"
	require.NoError(t, store.Save(ctx, mkDoc(exact, exact, exact, []string{exact}, map[string]any{"family_name": "Owner"})))

	for _, v := range exactVariants {
		for _, key := range [][3]string{{v, exact, exact}, {exact, v, exact}, {exact, exact, v}} {
			source, scope, documentID := key[0], key[1], key[2]

			_, err := store.Get(ctx, &model.MetaData{AuthenticSource: source, Scope: scope, DocumentID: documentID})
			assert.Errorf(t, err, "Get %q", key)
			_, err = store.GetByKey(ctx, source, scope, documentID)
			assert.Errorf(t, err, "GetByKey %q", key)
			assert.ErrorIsf(t, store.AddIdentity(ctx, &AddIdentityQuery{
				AuthenticSource: source, Scope: scope, DocumentID: documentID, IdentityMappingIDs: []string{"intruder"},
			}), helpers.ErrNoDocumentFound, "AddIdentity %q", key)
			assert.ErrorIsf(t, store.DeleteIdentity(ctx, &DeleteIdentityQuery{
				AuthenticSource: source, Scope: scope, DocumentID: documentID, AuthenticSourcePersonID: exact,
			}), helpers.ErrNoDocumentFound, "DeleteIdentity %q", key)
			assert.ErrorIsf(t, store.DeleteByKey(ctx, source, scope, documentID), helpers.ErrNoDocumentFound, "DeleteByKey %q", key)

			if slices.Contains(exactASCIIVariants, v) {
				assert.NoErrorf(t, store.Replace(ctx, mkDoc(source, scope, documentID, []string{"intruder"}, map[string]any{"family_name": "Intruder"})), "Replace %q", key)
				require.NoErrorf(t, store.Save(ctx, mkDoc(source, scope, documentID, []string{"beside"}, map[string]any{"family_name": "Beside"})), "Save %q", key)
				require.NoErrorf(t, store.DeleteByKey(ctx, source, scope, documentID), "delete %q", key)
			}
		}

		byIdentity, err := store.GetByIdentity(ctx, exact, v)
		require.NoError(t, err)
		assert.Emptyf(t, byIdentity, "GetByIdentity identity %q", v)
		byIdentity, err = store.GetByIdentity(ctx, v, exact)
		require.NoError(t, err)
		assert.Emptyf(t, byIdentity, "GetByIdentity scope %q", v)
	}

	full, err := store.GetByKey(ctx, exact, exact, exact)
	require.NoError(t, err)
	assert.Equal(t, "Owner", full.DocumentData["family_name"])
	assert.Equal(t, []string{exact}, full.IdentityMappingIDs)

	// "owner" reaches a JSON field and "exact" a key column.
	for term, want := range map[string]int{"OWNER": 1, "owner": 1, "EXACT": 1, "exact": 1, "Ówner": 0, "Exáct": 0, "Owner ": 0} {
		results, err := store.Search(ctx, &SearchDocumentsQuery{Search: term, Reach: resourcereach.Everything()})
		require.NoError(t, err)
		assert.Lenf(t, results, want, "Search %q", term)
	}
}

// testDatastoreReachContract holds the guarantee of the pair filter on one store:
// a document comes back only when the engine allows its source and scope. The
// fixture separates a value from its case and trailing-space variants.
func testDatastoreReachContract(t *testing.T, store DatastoreStore) {
	t.Helper()
	ctx := t.Context()

	const identity = "reach-identity"
	stored := []*model.CompleteDocument{
		mkDoc("A", "pid", "reach-1", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("A", "ehic", "reach-2", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("B", "pid", "reach-3", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("B", "ehic", "reach-4", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("a", "pid", "reach-5", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("A ", "pid", "reach-6", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("A", "PID", "reach-7", []string{identity}, map[string]any{"family_name": "x"}),
		mkDoc("eu-1", "pid", "reach-8", []string{identity}, map[string]any{"family_name": "x"}),
	}
	require.NoError(t, store.SaveMany(ctx, stored))

	rule := func(source, scope string) string {
		return "(vc (service apigw)(method POST)(path /p)(subject alice)(authentic_source " + source + ")(scope " + scope + "))"
	}
	for _, row := range []struct {
		name          string
		rules         []string
		source, scope string
		// leftOut: a form outside the filter, so the result is a subset.
		leftOut bool
	}{
		{name: "no rule", rules: []string{"(vc (service apigw)(method POST)(path /p)(subject bob)(authentic_source *)(scope *))"}},
		{name: "one pair", rules: []string{rule("A", "pid")}},
		{name: "disjoint pairs", rules: []string{rule("A", "pid"), rule("B", "ehic")}},
		{name: "set", rules: []string{rule("(* set A B)", "(* set pid)")}},
		{name: "wildcard source", rules: []string{rule("*", "pid")}},
		{name: "wildcard scope", rules: []string{rule("A", "*")}},
		{name: "everything", rules: []string{rule("*", "*")}},
		{name: "lower case value", rules: []string{rule("a", "pid")}},
		{name: "named pair within disjoint pairs", rules: []string{rule("A", "pid"), rule("B", "ehic")}, source: "A", scope: "pid"},
		{name: "named source within disjoint pairs", rules: []string{rule("A", "pid"), rule("B", "ehic")}, source: "A"},
		{name: "named lower case source", rules: []string{rule("*", "*")}, source: "a"},
		{name: "named scope with wildcard source", rules: []string{rule("*", "pid")}, scope: "pid"},
		{name: "prefix source", rules: []string{rule("eu*", "pid")}, leftOut: true},
		{name: "prefix source, named", rules: []string{rule("eu*", "pid")}, source: "eu-1", scope: "pid"},
		{name: "suffix scope, named", rules: []string{rule("A", "(* suffix id)")}, source: "A", scope: "pid"},
	} {
		t.Run(row.name, func(t *testing.T) {
			engine, err := httphelpers.BuildSPOCPEngine(model.APIAuth{Rules: row.rules})
			require.NoError(t, err)
			reach, err := resourcereach.Resolve(engine, "apigw", "POST", "/p", "alice")
			require.NoError(t, err)
			reach = reach.Selecting(row.source, row.scope)

			want := []string{}
			for _, doc := range stored {
				if (row.source == "" || row.source == doc.Meta.AuthenticSource) && (row.scope == "" || row.scope == doc.Meta.Scope) &&
					engine.QueryElement(httphelpers.BuildSPOCPQuery("apigw", "POST", "/p", "alice", doc.Meta.AuthenticSource, doc.Meta.Scope)) {
					want = append(want, doc.Meta.DocumentID)
				}
			}
			compare := func(from string, received []string) {
				if row.leftOut {
					assert.Subset(t, want, received, "documents received from %s", from)
					return
				}
				assert.ElementsMatch(t, want, received, "documents received from %s", from)
			}

			listed, err := store.List(ctx, &ListQuery{IdentityMappingID: identity, AuthenticSource: row.source, Scope: row.scope, Reach: reach})
			require.NoError(t, err)
			listedIDs := make([]string, 0, len(listed))
			for _, doc := range listed {
				listedIDs = append(listedIDs, doc.Meta.DocumentID)
			}
			compare("List", listedIDs)

			// The search term has a condition of its own beside the pair condition.
			for _, term := range []string{"", identity} {
				found, err := store.Search(ctx, &SearchDocumentsQuery{Search: term, AuthenticSource: row.source, Scope: row.scope, Limit: 200, Reach: reach})
				require.NoError(t, err)
				foundIDs := make([]string, 0, len(found))
				for _, doc := range found {
					if strings.HasPrefix(doc.Meta.DocumentID, "reach-") {
						foundIDs = append(foundIDs, doc.Meta.DocumentID)
					}
				}
				compare("Search", foundIDs)
			}
		})
	}

	// The zero value matches no document.
	listed, err := store.List(ctx, &ListQuery{IdentityMappingID: identity})
	require.NoError(t, err)
	assert.Empty(t, listed)
	found, err := store.Search(ctx, &SearchDocumentsQuery{Search: identity})
	require.NoError(t, err)
	assert.Empty(t, found)
}

// testDatastoreReturnsPlainValues holds every read path to the literal saved
// document: consumers walk nested claims as map[string]any and []any.
func testDatastoreReturnsPlainValues(t *testing.T, store DatastoreStore) {
	t.Helper()
	ctx := t.Context()

	saved := func() map[string]any {
		return map[string]any{
			"given_name": "g",
			"identity": map[string]any{
				"name":        "n",
				"nationality": []any{"SE", "FI"},
				"no_fields":   map[string]any{},
				"no_elements": []any{},
				"residence":   map[string]any{"city": "c"},
			},
			"addresses": []any{
				map[string]any{"city": "a", "lines": []any{"l1", "l2"}},
				[]any{map[string]any{"in": "array in array"}},
			},
		}
	}
	doc := mkDoc("PLAIN", "pid", "plain-1", []string{"plain-identity"}, saved())
	require.NoError(t, store.Save(ctx, doc))

	reads := map[string]func() (any, error){
		"Get": func() (any, error) {
			got, err := store.Get(ctx, doc.Meta)
			if err != nil {
				return nil, err
			}
			return got.DocumentData, nil
		},
		"GetByKey": func() (any, error) {
			got, err := store.GetByKey(ctx, "PLAIN", "pid", "plain-1")
			if err != nil {
				return nil, err
			}
			return got.DocumentData, nil
		},
		"GetByIdentity": func() (any, error) {
			got, err := store.GetByIdentity(ctx, "pid", "plain-identity")
			if err != nil {
				return nil, err
			}
			require.Contains(t, got, "PLAIN")
			return got["PLAIN"].DocumentData, nil
		},
		"Search": func() (any, error) {
			got, err := store.Search(ctx, &SearchDocumentsQuery{AuthenticSource: "PLAIN", Scope: "pid", Reach: resourcereach.Everything()})
			if err != nil {
				return nil, err
			}
			require.Len(t, got, 1)
			return got[0].DocumentData, nil
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			got, err := read()
			require.NoError(t, err)
			assert.Equal(t, saved(), got)
		})
	}

	testDatastoreExpiryContract(t, store)
}

// testDatastoreExpiryContract pins what every backend does with
// meta.valid_not_after. Run against Postgres, MariaDB and MongoDB from the
// one place, because an expiry honoured by two stores out of three is an
// issuer that expires documents depending on how it was deployed.
func testDatastoreExpiryContract(t *testing.T, store DatastoreStore) {
	t.Helper()
	ctx := t.Context()

	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(24 * time.Hour)

	expired := mkDoc("EXPIRY", "pid", "gone", []string{"expiry-identity"}, map[string]any{"n": "1"})
	expired.Meta.ValidNotAfter = &past
	require.NoError(t, store.Save(ctx, expired))

	live := mkDoc("EXPIRY-LIVE", "pid", "still-here", []string{"expiry-identity"}, map[string]any{"n": "2"})
	live.Meta.ValidNotAfter = &future
	require.NoError(t, store.Save(ctx, live))

	// No valid_not_after at all: every document written before the field
	// existed looks like this, and none of them expires.
	undated := mkDoc("EXPIRY-UNDATED", "pid", "no-expiry", []string{"expiry-identity"}, map[string]any{"n": "3"})
	require.NoError(t, store.Save(ctx, undated))

	t.Run("GetByKey refuses a document past its validity", func(t *testing.T) {
		_, err := store.GetByKey(ctx, "EXPIRY", "pid", "gone")
		require.ErrorIs(t, err, helpers.ErrDocumentExpired)
	})

	t.Run("GetByKey returns a document still within its validity", func(t *testing.T) {
		got, err := store.GetByKey(ctx, "EXPIRY-LIVE", "pid", "still-here")
		require.NoError(t, err)
		assert.Equal(t, "still-here", got.Meta.DocumentID)
	})

	t.Run("GetByKey returns a document with no validity set", func(t *testing.T) {
		got, err := store.GetByKey(ctx, "EXPIRY-UNDATED", "pid", "no-expiry")
		require.NoError(t, err)
		assert.Equal(t, "no-expiry", got.Meta.DocumentID)
	})

	t.Run("GetByKeyIncludingExpired returns the expired document", func(t *testing.T) {
		got, err := store.GetByKeyIncludingExpired(ctx, "EXPIRY", "pid", "gone")
		require.NoError(t, err)
		assert.Equal(t, "gone", got.Meta.DocumentID)
	})

	t.Run("GetByIdentity omits the expired document and keeps the others", func(t *testing.T) {
		got, err := store.GetByIdentity(ctx, "pid", "expiry-identity")
		require.NoError(t, err)
		assert.NotContains(t, got, "EXPIRY", "a document past valid_not_after must not reach issuance")
		assert.Contains(t, got, "EXPIRY-LIVE")
		assert.Contains(t, got, "EXPIRY-UNDATED")
	})

	// An operator must be able to clear out an expired document by hand.
	// Expiry withholds a document from issuance; it does not put the row
	// beyond the reach of the administrative API, which is the only thing
	// that removes it at all.
	t.Run("an expired document can still be deleted administratively", func(t *testing.T) {
		require.NoError(t, store.DeleteByKey(ctx, "EXPIRY", "pid", "gone"))
		_, err := store.GetByKeyIncludingExpired(ctx, "EXPIRY", "pid", "gone")
		require.Error(t, err)
	})
}

// Replace holds the parent row for the life of its transaction.
//
// datastore_identity_mapping has a foreign key onto datastore, and Replace
// rewrites the mappings after checking that the parent is there. A
// retention sweep deleting the parent in between left that insert
// violating the key: an error, where Replace's contract for a key that has
// gone is a no-op - and the importer returns on it before reaching the
// re-check that would have put the fixture back, so the rest of the file
// is never imported.
//
// The delete is taken first and held open, so Replace must be waiting on
// the row before the commit decides what it sees.
func testReplaceWaitsForAnOpenDelete(t *testing.T, store *SQLDatastoreColl, sqlDB *sqlx.DB, dialect sqlstore.Dialect) {
	t.Helper()
	ctx := t.Context()

	doc := mkDoc("LOCKRACE", "pid", "doc", []string{"lock-id"}, map[string]any{"n": "1"})
	require.NoError(t, store.Save(ctx, doc))

	tx, err := sqlDB.BeginTxx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback() //nolint:errcheck
	_, err = tx.ExecContext(ctx, dialect.Rebind(
		`DELETE FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ?`),
		"LOCKRACE", "pid", "doc")
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		replacement := mkDoc("LOCKRACE", "pid", "doc", []string{"lock-id-2"}, map[string]any{"n": "2"})
		done <- store.Replace(ctx, replacement)
	}()

	// Ordering guard, not the assertion: the open delete holds the row,
	// so a Replace that has started cannot have got past it.
	select {
	case err := <-done:
		t.Fatalf("Replace ran past a row an open delete holds: %v", err)
	case <-time.After(time.Second):
	}

	require.NoError(t, tx.Commit())
	require.NoError(t, <-done,
		"the key has gone, so Replace is the documented no-op rather than a foreign-key error")

	_, err = store.GetByKeyIncludingExpired(ctx, "LOCKRACE", "pid", "doc")
	require.Error(t, err, "the replacement must not resurrect a swept document")
}

func TestSQLDatastoreColl_Postgres(t *testing.T) {
	sqlDB, dialect := sqltest.StartPostgres(t)

	store := NewSQLDatastoreColl(newTestService(t), sqlDB, dialect)
	testDatastoreStoreContract(t, store)
	testReplaceWaitsForAnOpenDelete(t, store, sqlDB, dialect)
}

func TestSQLDatastoreColl_MariaDB(t *testing.T) {
	sqlDB, dialect := sqltest.StartMariaDB(t)

	store := NewSQLDatastoreColl(newTestService(t), sqlDB, dialect)
	testDatastoreStoreContract(t, store)
	testReplaceWaitsForAnOpenDelete(t, store, sqlDB, dialect)
}
