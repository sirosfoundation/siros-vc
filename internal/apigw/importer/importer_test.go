package importer

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/apigw/db"
	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadBootstrapFile(t *testing.T) {
	payload := []byte(`{"100":{"meta":{"scope":"microcredential"}}}`)

	t.Run("plain json", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "microcredential.json")
		require.NoError(t, os.WriteFile(path, payload, 0o600))

		got, err := readBootstrapFile(path)
		require.NoError(t, err)
		assert.Equal(t, payload, got)
	})

	t.Run("gzip json yields identical bytes", func(t *testing.T) {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, err := zw.Write(payload)
		require.NoError(t, err)
		require.NoError(t, zw.Close())

		path := filepath.Join(t.TempDir(), "microcredential.json.gz")
		require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

		got, err := readBootstrapFile(path)
		require.NoError(t, err)
		assert.Equal(t, payload, got)
	})

	t.Run("corrupt gzip errors", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "broken.json.gz")
		require.NoError(t, os.WriteFile(path, append(gzipMagic, 0x00, 0x01), 0o600))

		_, err := readBootstrapFile(path)
		assert.Error(t, err)
	})
}

// fakeDatastore is a minimal in-memory db.DatastoreStore for exercising the
// per-document import logic. Only GetByKey and Save carry behaviour; the rest
// satisfy the interface and are unused by importDocuments.
type fakeDatastore struct {
	present  map[string]bool
	saved    []*model.CompleteDocument
	replaced []*model.CompleteDocument
	getByKey func(authenticSource, scope, documentID string) (*model.CompleteDocument, error)
	save     func(doc *model.CompleteDocument) error
	replace  func(doc *model.CompleteDocument) error

	// presentExpired holds natural keys whose stored document has passed
	// its valid_not_after. They occupy their key exactly as present does.
	presentExpired map[string]bool
}

func naturalKey(authenticSource, scope, documentID string) string {
	return authenticSource + "\x00" + scope + "\x00" + documentID
}

// GetByKey mirrors the real stores: an expired document is refused. The
// importer must NOT use it, because a taken natural key is taken whether or
// not the document behind it has expired.
func (f *fakeDatastore) GetByKey(_ context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	if f.getByKey != nil {
		return f.getByKey(authenticSource, scope, documentID)
	}
	if f.presentExpired[naturalKey(authenticSource, scope, documentID)] {
		return nil, helpers.ErrDocumentExpired
	}
	if f.present[naturalKey(authenticSource, scope, documentID)] {
		return &model.CompleteDocument{}, nil
	}
	return nil, helpers.ErrNoDocumentFound
}

func (f *fakeDatastore) GetByKeyIncludingExpired(_ context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	if f.getByKey != nil {
		return f.getByKey(authenticSource, scope, documentID)
	}
	key := naturalKey(authenticSource, scope, documentID)
	if f.present[key] || f.presentExpired[key] {
		return &model.CompleteDocument{}, nil
	}
	return nil, helpers.ErrNoDocumentFound
}

func (f *fakeDatastore) Save(_ context.Context, doc *model.CompleteDocument) error {
	if f.save != nil {
		return f.save(doc)
	}
	if f.present == nil {
		f.present = map[string]bool{}
	}
	f.present[naturalKey(doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID)] = true
	f.saved = append(f.saved, doc)
	return nil
}

func (f *fakeDatastore) Count(context.Context) (int64, error) { return 0, nil }
func (f *fakeDatastore) SaveMany(context.Context, []*model.CompleteDocument) error {
	return nil
}
func (f *fakeDatastore) AddIdentity(context.Context, *db.AddIdentityQuery) error { return nil }
func (f *fakeDatastore) DeleteIdentity(context.Context, *db.DeleteIdentityQuery) error {
	return nil
}
func (f *fakeDatastore) Delete(context.Context, *model.MetaData) error { return nil }
func (f *fakeDatastore) Get(context.Context, *model.MetaData) (*model.Document, error) {
	return nil, nil
}
func (f *fakeDatastore) GetByIdentity(context.Context, string, string) (map[string]*model.CompleteDocument, error) {
	return nil, nil
}
func (f *fakeDatastore) List(context.Context, *db.ListQuery) ([]*model.DocumentList, error) {
	return nil, nil
}
func (f *fakeDatastore) Replace(_ context.Context, doc *model.CompleteDocument) error {
	if f.replace != nil {
		return f.replace(doc)
	}
	f.replaced = append(f.replaced, doc)
	return nil
}
func (f *fakeDatastore) DeleteByKey(context.Context, string, string, string) error {
	return nil
}
func (f *fakeDatastore) Search(context.Context, *db.SearchDocumentsQuery) ([]*model.CompleteDocument, error) {
	return nil, nil
}
func (f *fakeDatastore) ListAuthenticSources(context.Context) ([]string, error) {
	return nil, nil
}

func writeDocsFile(t *testing.T, docs map[string]*model.CompleteDocument) string {
	t.Helper()
	b, err := json.Marshal(docs)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "microcredential.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))
	return path
}

func doc(id string) *model.CompleteDocument {
	return &model.CompleteDocument{
		Meta: &model.MetaData{
			AuthenticSource: "Ladok",
			Scope:           "microcredential",
			DocumentID:      "document_id_" + id,
		},
	}
}

func TestImportDocuments_SavesMissing(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100"), "101": doc("101")})
	store := &fakeDatastore{present: map[string]bool{}}

	err := importDocuments(context.Background(), path, "microcredential", nil, false, store, logger.NewSimple("test"))
	require.NoError(t, err)
	assert.Len(t, store.saved, 2)
}

func TestImportDocuments_SkipsExisting(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100"), "101": doc("101")})
	store := &fakeDatastore{present: map[string]bool{
		naturalKey("Ladok", "microcredential", "document_id_100"): true,
	}}

	err := importDocuments(context.Background(), path, "microcredential", nil, false, store, logger.NewSimple("test"))
	require.NoError(t, err)
	require.Len(t, store.saved, 1)
	assert.Equal(t, "document_id_101", store.saved[0].Meta.DocumentID)
}

func TestImportDocuments_ReplaceExistingReplaces(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100"), "101": doc("101")})
	store := &fakeDatastore{present: map[string]bool{
		naturalKey("Ladok", "microcredential", "document_id_100"): true,
	}}

	err := importDocuments(context.Background(), path, "microcredential", nil, true, store, logger.NewSimple("test"))
	require.NoError(t, err)
	// The present document is replaced, the missing one is saved.
	require.Len(t, store.replaced, 1)
	assert.Equal(t, "document_id_100", store.replaced[0].Meta.DocumentID)
	require.Len(t, store.saved, 1)
	assert.Equal(t, "document_id_101", store.saved[0].Meta.DocumentID)
}

// Replace writes nothing when the natural key has gone, and reports no
// error for it: a retention sweep that reached an already-due document
// between the presence check and the replacement would otherwise lose the
// regenerated fixture and have the import count it as replaced.
func TestImportDocuments_ReplaceReSavesADocumentSweptFromUnderIt(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	key := naturalKey("Ladok", "microcredential", "document_id_100")
	store := &fakeDatastore{present: map[string]bool{key: true}}
	// The sweep lands here: Replace finds no row and writes nothing.
	store.replace = func(doc *model.CompleteDocument) error {
		delete(store.present, key)
		store.replaced = append(store.replaced, doc)
		return nil
	}

	err := importDocuments(context.Background(), path, "microcredential", nil, true, store, logger.NewSimple("test"))
	require.NoError(t, err)

	require.Len(t, store.saved, 1, "the swept document must be re-saved, not silently dropped")
	assert.Equal(t, "document_id_100", store.saved[0].Meta.DocumentID)
	assert.True(t, store.present[key], "the fixture is back in the store")
}

// Every replica importing this file reaches the re-save together when a
// sweep took the key, and only one insert wins. A loser that reported the
// uniqueness error would abort the file and leave every later fixture
// unprocessed - which the first-insert path has always avoided and this
// one did not.
func TestImportDocuments_ReSaveLosesTheRaceAndCarriesOn(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	key := naturalKey("Ladok", "microcredential", "document_id_100")
	store := &fakeDatastore{present: map[string]bool{key: true}}
	store.replace = func(doc *model.CompleteDocument) error {
		delete(store.present, key)
		store.replaced = append(store.replaced, doc)
		return nil
	}
	// Another replica's re-save lands first: this one fails on the
	// unique key, and the follow-up presence check finds the fixture
	// already back.
	store.save = func(d *model.CompleteDocument) error {
		store.present[naturalKey(d.Meta.AuthenticSource, d.Meta.Scope, d.Meta.DocumentID)] = true
		return errors.New("duplicate key")
	}

	err := importDocuments(context.Background(), path, "microcredential", nil, true, store, logger.NewSimple("test"))
	require.NoError(t, err, "losing the re-save race is not an import failure")
	assert.True(t, store.present[key], "the fixture is in the store, which is all the import wanted")
}

// The same re-save with the key still absent is a real failure.
func TestImportDocuments_ReSaveErrorPropagates(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	key := naturalKey("Ladok", "microcredential", "document_id_100")
	boom := errors.New("disk full")
	store := &fakeDatastore{present: map[string]bool{key: true}}
	store.replace = func(doc *model.CompleteDocument) error {
		delete(store.present, key)
		store.replaced = append(store.replaced, doc)
		return nil
	}
	store.save = func(*model.CompleteDocument) error { return boom }

	err := importDocuments(context.Background(), path, "microcredential", nil, true, store, logger.NewSimple("test"))
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
}

func TestImportDocuments_LookupErrorPropagates(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	boom := errors.New("datastore down")
	store := &fakeDatastore{getByKey: func(string, string, string) (*model.CompleteDocument, error) {
		return nil, boom
	}}

	err := importDocuments(context.Background(), path, "microcredential", nil, false, store, logger.NewSimple("test"))
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
}

func TestImportDocuments_SaveRaceSkips(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	present := map[string]bool{}
	store := &fakeDatastore{
		present: present,
		// A concurrent importer wins the race: Save fails on the unique key
		// and the document now exists, so the follow-up presence check sees it.
		save: func(d *model.CompleteDocument) error {
			present[naturalKey(d.Meta.AuthenticSource, d.Meta.Scope, d.Meta.DocumentID)] = true
			return errors.New("duplicate key")
		},
	}

	err := importDocuments(context.Background(), path, "microcredential", nil, false, store, logger.NewSimple("test"))
	require.NoError(t, err)
	assert.Empty(t, store.saved)
}

func TestImportDocuments_SaveErrorPropagates(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	boom := errors.New("disk full")
	store := &fakeDatastore{
		present: map[string]bool{},
		// Save fails and the document is still absent, so the error is real.
		save: func(*model.CompleteDocument) error { return boom },
	}

	err := importDocuments(context.Background(), path, "microcredential", nil, false, store, logger.NewSimple("test"))
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
}

// fakeMappingStore is a minimal identityMappingStore recording the mappings
// passed to EnsureMapping and optionally failing on a chosen person id.
type fakeMappingStore struct {
	ensured  []*model.IdentityMapping
	failOnID string
	failErr  error
}

func (f *fakeMappingStore) EnsureMapping(_ context.Context, mapping *model.IdentityMapping) error {
	if f.failErr != nil && mapping.AuthenticSourcePersonID == f.failOnID {
		return f.failErr
	}
	f.ensured = append(f.ensured, mapping)
	return nil
}

func writeMappingsFile(t *testing.T, mappings map[string][]*model.IdentityMapping) string {
	t.Helper()
	b, err := json.Marshal(mappings)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "identity_mappings.json")
	require.NoError(t, os.WriteFile(path, b, 0o600))
	return path
}

func mapping(personID string) *model.IdentityMapping {
	return &model.IdentityMapping{
		AuthenticSourcePersonID: personID,
		AuthenticSource:         "Ladok",
		Attributes:              map[string]string{"family_name": "Doe"},
	}
}

func TestImportIdentityMappings_EnsuresEach(t *testing.T) {
	path := writeMappingsFile(t, map[string][]*model.IdentityMapping{
		"100": {mapping("p100")},
		"101": {mapping("p101")},
	})
	store := &fakeMappingStore{}

	err := importIdentityMappings(context.Background(), path, nil, store, logger.NewSimple("test"))
	require.NoError(t, err)
	// Every mapping is routed through the insert-if-absent EnsureMapping; existing
	// ones stay unchanged there, newly added ones are inserted on a rerun.
	require.Len(t, store.ensured, 2)
	ids := []string{store.ensured[0].AuthenticSourcePersonID, store.ensured[1].AuthenticSourcePersonID}
	assert.ElementsMatch(t, []string{"p100", "p101"}, ids)
}

func TestImportIdentityMappings_FiltersUsers(t *testing.T) {
	path := writeMappingsFile(t, map[string][]*model.IdentityMapping{
		"100": {mapping("p100")},
		"101": {mapping("p101")},
	})
	store := &fakeMappingStore{}

	err := importIdentityMappings(context.Background(), path, []string{"101"}, store, logger.NewSimple("test"))
	require.NoError(t, err)
	require.Len(t, store.ensured, 1)
	assert.Equal(t, "p101", store.ensured[0].AuthenticSourcePersonID)
}

func TestImportIdentityMappings_EnsureErrorPropagates(t *testing.T) {
	path := writeMappingsFile(t, map[string][]*model.IdentityMapping{"100": {mapping("p100")}})
	boom := errors.New("mapping store down")
	store := &fakeMappingStore{failOnID: "p100", failErr: boom}

	err := importIdentityMappings(context.Background(), path, nil, store, logger.NewSimple("test"))
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
}

// An expired document occupies its natural key exactly as a live one does.
// The importer's existence check therefore has to see it: read through the
// filtered GetByKey instead and the check reports "absent", the Save runs
// into the uniqueness index, and the import aborts part-way through,
// leaving every later fixture unprocessed.
func TestImportDocuments_SkipsExistingExpired(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100"), "101": doc("101")})
	store := &fakeDatastore{
		present: map[string]bool{},
		presentExpired: map[string]bool{
			naturalKey("Ladok", "microcredential", "document_id_100"): true,
		},
	}

	err := importDocuments(context.Background(), path, "microcredential", nil, false, store, logger.NewSimple("test"))
	require.NoError(t, err, "an expired document already present must not abort the import")
	require.Len(t, store.saved, 1, "only the absent document is saved")
	assert.Equal(t, "document_id_101", store.saved[0].Meta.DocumentID)
}

// And with replace_existing, the expired document is the one most worth
// replacing: a fixture whose validity dates were regenerated is exactly
// the case the flag exists for.
func TestImportDocuments_ReplacesExistingExpired(t *testing.T) {
	path := writeDocsFile(t, map[string]*model.CompleteDocument{"100": doc("100")})
	store := &fakeDatastore{
		present: map[string]bool{},
		presentExpired: map[string]bool{
			naturalKey("Ladok", "microcredential", "document_id_100"): true,
		},
	}

	err := importDocuments(context.Background(), path, "microcredential", nil, true, store, logger.NewSimple("test"))
	require.NoError(t, err)
	assert.Empty(t, store.saved, "an existing key is replaced, not inserted")
	require.Len(t, store.replaced, 1)
	assert.Equal(t, "document_id_100", store.replaced[0].Meta.DocumentID)
}

// The importer never issues or sweeps; these exist so the fake satisfies
// db.DatastoreStore.
func (f *fakeDatastore) MarkIssued(_ context.Context, _ *model.MetaData, _ db.Issuance) error {
	return nil
}

func (f *fakeDatastore) SweepExpired(_ context.Context, _ time.Time, _ db.RetentionScopes) (int64, int64, error) {
	return 0, 0, nil
}

func (f *fakeDatastore) BackfillDeadlines(_ context.Context, _ db.RetentionScopes, _ int64) (int64, int64, error) {
	return 0, 0, nil
}

func (f *fakeDatastore) ClearDeadlines(_ context.Context, _ db.RetentionScopes, _ int64) (int64, int64, error) {
	return 0, 0, nil
}
