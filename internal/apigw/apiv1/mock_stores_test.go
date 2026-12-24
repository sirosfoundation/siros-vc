package apiv1

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/apigw/db"
	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/model"
)

// memoryDatastoreStore is an in-memory implementation of db.DatastoreStore for testing.
type memoryDatastoreStore struct {
	mu   sync.RWMutex
	docs map[string]*model.CompleteDocument // key: "authentic_source|scope|document_id"

	// retention, when set, is what MarkIssued applies. Left zero the
	// store keeps documents indefinitely, as the real one does.
	retention model.Retention

	// issued records the keys MarkIssued was called for, in order.
	issued []string
}

func newMemoryDatastoreStore() *memoryDatastoreStore {
	return &memoryDatastoreStore{
		docs: make(map[string]*model.CompleteDocument),
	}
}

func docKey(authenticSource, scope, documentID string) string {
	return fmt.Sprintf("%s|%s|%s", authenticSource, scope, documentID)
}

func (m *memoryDatastoreStore) Count(_ context.Context) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return int64(len(m.docs)), nil
}

func (m *memoryDatastoreStore) Save(_ context.Context, doc *model.CompleteDocument) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID)
	if _, exists := m.docs[key]; exists {
		return fmt.Errorf("document already exists: %s", key)
	}
	m.docs[key] = doc
	return nil
}

func (m *memoryDatastoreStore) Replace(_ context.Context, doc *model.CompleteDocument) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID)
	m.docs[key] = doc
	return nil
}

func (m *memoryDatastoreStore) Get(_ context.Context, meta *model.MetaData) (*model.Document, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := docKey(meta.AuthenticSource, meta.Scope, meta.DocumentID)
	doc, ok := m.docs[key]
	if !ok {
		return nil, helpers.ErrNoDocumentFound
	}
	return &model.Document{
		Meta:         doc.Meta,
		DocumentData: doc.DocumentData,
	}, nil
}

// GetByKey mirrors the real stores: a document past its valid_not_after is
// refused rather than returned, so a handler tested against this mock meets
// the same refusal it meets in a deployment.
func (m *memoryDatastoreStore) GetByKey(_ context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := docKey(authenticSource, scope, documentID)
	doc, ok := m.docs[key]
	if !ok {
		return nil, helpers.ErrNoDocumentFound
	}
	if doc.Meta.ExpiredAt(time.Now().UTC()) {
		return nil, helpers.ErrDocumentExpired
	}
	return doc, nil
}

func (m *memoryDatastoreStore) GetByKeyIncludingExpired(_ context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key := docKey(authenticSource, scope, documentID)
	doc, ok := m.docs[key]
	if !ok {
		return nil, helpers.ErrNoDocumentFound
	}
	return doc, nil
}

func (m *memoryDatastoreStore) Delete(_ context.Context, meta *model.MetaData) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(meta.AuthenticSource, meta.Scope, meta.DocumentID)
	if _, exists := m.docs[key]; !exists {
		return helpers.ErrNoDocumentFound
	}
	delete(m.docs, key)
	return nil
}

func (m *memoryDatastoreStore) DeleteByKey(_ context.Context, authenticSource, scope, documentID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(authenticSource, scope, documentID)
	if _, exists := m.docs[key]; !exists {
		return helpers.ErrNoDocumentFound
	}
	delete(m.docs, key)
	return nil
}

func (m *memoryDatastoreStore) GetByIdentity(_ context.Context, scope, identityMappingID string) (map[string]*model.CompleteDocument, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make(map[string]*model.CompleteDocument)
	for _, doc := range m.docs {
		if doc.Meta.Scope != scope {
			continue
		}
		// Mirrors the real stores, which exclude expired documents from
		// this read: it is an issuance path, and returning them is how
		// an expired document gets issued.
		if doc.Meta.ExpiredAt(time.Now().UTC()) {
			continue
		}
		if slices.Contains(doc.IdentityMappingIDs, identityMappingID) {
			result[doc.Meta.AuthenticSource] = doc
		}
	}
	return result, nil
}

func (m *memoryDatastoreStore) List(_ context.Context, query *db.ListQuery) ([]*model.DocumentList, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []*model.DocumentList
	for _, doc := range m.docs {
		if query.AuthenticSource != "" && doc.Meta.AuthenticSource != query.AuthenticSource {
			continue
		}
		if query.Scope != "" && doc.Meta.Scope != query.Scope {
			continue
		}
		if !slices.Contains(doc.IdentityMappingIDs, query.IdentityMappingID) {
			continue
		}
		result = append(result, &model.DocumentList{
			Meta: doc.Meta,
		})
	}
	return result, nil
}

func (m *memoryDatastoreStore) AddIdentity(_ context.Context, query *db.AddIdentityQuery) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(query.AuthenticSource, query.Scope, query.DocumentID)
	doc, ok := m.docs[key]
	if !ok {
		return helpers.ErrNoDocumentFound
	}
	for _, newID := range query.IdentityMappingIDs {
		if !slices.Contains(doc.IdentityMappingIDs, newID) {
			doc.IdentityMappingIDs = append(doc.IdentityMappingIDs, newID)
		}
	}
	return nil
}

func (m *memoryDatastoreStore) DeleteIdentity(_ context.Context, query *db.DeleteIdentityQuery) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(query.AuthenticSource, query.Scope, query.DocumentID)
	doc, ok := m.docs[key]
	if !ok {
		return helpers.ErrNoDocumentFound
	}
	filtered := make([]string, 0, len(doc.IdentityMappingIDs))
	for _, id := range doc.IdentityMappingIDs {
		if id != query.AuthenticSourcePersonID {
			filtered = append(filtered, id)
		}
	}
	doc.IdentityMappingIDs = filtered
	return nil
}

func (m *memoryDatastoreStore) Search(_ context.Context, _ *db.SearchDocumentsQuery) ([]*model.CompleteDocument, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*model.CompleteDocument
	for _, doc := range m.docs {
		result = append(result, doc)
	}
	return result, nil
}

func (m *memoryDatastoreStore) SaveMany(ctx context.Context, docs []*model.CompleteDocument) error {
	for _, doc := range docs {
		if err := m.Save(ctx, doc); err != nil {
			return err
		}
	}
	return nil
}

func (m *memoryDatastoreStore) ListAuthenticSources(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := map[string]struct{}{}
	for _, doc := range m.docs {
		if doc.Meta.AuthenticSource != "" {
			seen[doc.Meta.AuthenticSource] = struct{}{}
		}
	}
	result := make([]string, 0, len(seen))
	for s := range seen {
		result = append(result, s)
	}
	return result, nil
}

// memoryIdentityMappingStore is an in-memory implementation of db.IdentityMappingStore for testing.
type memoryIdentityMappingStore struct {
	mu       sync.RWMutex
	mappings map[string]*model.IdentityMapping // key: "authentic_source|authentic_source_person_id"
}

func newMemoryIdentityMappingStore() *memoryIdentityMappingStore {
	return &memoryIdentityMappingStore{
		mappings: make(map[string]*model.IdentityMapping),
	}
}

func mappingKey(authenticSource, personID string) string {
	return fmt.Sprintf("%s|%s", authenticSource, personID)
}

func (m *memoryIdentityMappingStore) Count(_ context.Context) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return int64(len(m.mappings)), nil
}

func (m *memoryIdentityMappingStore) CreateMapping(_ context.Context, mapping *model.IdentityMapping) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := mappingKey(mapping.AuthenticSource, mapping.AuthenticSourcePersonID)
	if _, exists := m.mappings[key]; exists {
		return fmt.Errorf("mapping already exists: %s", key)
	}
	m.mappings[key] = mapping
	return nil
}

func (m *memoryIdentityMappingStore) EnsureMapping(_ context.Context, mapping *model.IdentityMapping) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := mappingKey(mapping.AuthenticSource, mapping.AuthenticSourcePersonID)
	if _, exists := m.mappings[key]; !exists {
		m.mappings[key] = mapping
	}
	return nil
}

func (m *memoryIdentityMappingStore) ResolveMapping(_ context.Context, query *db.ResolveMappingQuery) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, mapping := range m.mappings {
		if query.AuthenticSource != "" && mapping.AuthenticSource != query.AuthenticSource {
			continue
		}
		if matchAttributes(mapping.Attributes, query.Attributes) {
			return mapping.AuthenticSourcePersonID, nil
		}
	}
	return "", helpers.ErrNoIdentityFound
}

func matchAttributes(stored map[string]string, query map[string]string) bool {
	if len(query) == 0 {
		return false
	}
	for key, val := range query {
		storedVal, ok := stored[key]
		if !ok || storedVal != val {
			return false
		}
	}
	return true
}

func (m *memoryIdentityMappingStore) UpdateMapping(_ context.Context, mapping *model.IdentityMapping) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := mappingKey(mapping.AuthenticSource, mapping.AuthenticSourcePersonID)
	existing, ok := m.mappings[key]
	if !ok {
		return helpers.ErrNoIdentityFound
	}
	existing.Attributes = mapping.Attributes
	return nil
}

func (m *memoryIdentityMappingStore) DeleteMapping(_ context.Context, query *db.DeleteMappingQuery) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := mappingKey(query.AuthenticSource, query.AuthenticSourcePersonID)
	if _, exists := m.mappings[key]; !exists {
		return helpers.ErrNoIdentityFound
	}
	delete(m.mappings, key)
	return nil
}

func (m *memoryIdentityMappingStore) SearchMappings(_ context.Context, _ *db.SearchMappingsQuery) ([]*model.IdentityMapping, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*model.IdentityMapping
	for _, mapping := range m.mappings {
		result = append(result, mapping)
	}
	return result, nil
}

func (m *memoryIdentityMappingStore) CreateMappings(ctx context.Context, mappings []*model.IdentityMapping) error {
	for _, mapping := range mappings {
		if err := m.CreateMapping(ctx, mapping); err != nil {
			return err
		}
	}
	return nil
}

// MarkIssued mirrors the real stores: it records that an issuance happened
// and writes the deadline the on_issuance rule produces.
func (m *memoryDatastoreStore) MarkIssued(_ context.Context, meta *model.MetaData, issuance db.Issuance) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := docKey(meta.AuthenticSource, meta.Scope, meta.DocumentID)
	doc, ok := m.docs[key]
	if !ok {
		return helpers.ErrNoDocumentFound
	}
	m.issued = append(m.issued, key)

	rule, ok := m.retention.RuleFor(model.RetentionOnIssuance)
	if !ok {
		return nil
	}
	deadline := rule.DeadlineFrom(issuance.At.UTC())
	// The horizon floor and the deadline guard, mirrored from the real
	// stores: a fake that stamps whatever it is handed would let a test
	// of either pass against behaviour no backend has. A document never
	// issued may have its deadline shortened; once issued the deadline
	// only moves later, because it is a promise to a context that may
	// outlive a later issuance's.
	if deadline.Before(issuance.Horizon) {
		deadline = issuance.Horizon.UTC()
	}
	issuedAt := issuance.At.UTC()
	if doc.Meta.IssuedAt != nil && doc.Meta.DeleteAfter != nil && !doc.Meta.DeleteAfter.Before(deadline) {
		return nil
	}
	doc.Meta.DeleteAfter = &deadline
	doc.Meta.IssuedAt = &issuedAt
	return nil
}

func (m *memoryDatastoreStore) SweepExpired(_ context.Context, now time.Time, scopes db.RetentionScopes) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if scopes.Empty() {
		return 0, 0, nil
	}
	var n int64
	for key, doc := range m.docs {
		if !memoryScopeSelected(scopes, doc.Meta.Scope) {
			continue
		}
		if doc.Meta.DeleteAfter != nil && !doc.Meta.DeleteAfter.After(now) {
			delete(m.docs, key)
			n++
		}
	}
	// Nothing here is swept concurrently, so the selection is what was
	// deleted.
	return n, n, nil
}

// memoryScopeSelected mirrors the backends' scope filter.
func memoryScopeSelected(scopes db.RetentionScopes, scope string) bool {
	if scopes.All {
		return !slices.Contains(scopes.Except, scope)
	}
	return slices.Contains(scopes.Only, scope)
}

// BackfillDeadlines is a no-op here: these tests stamp deadlines through
// Save and MarkIssued, which is the path they are about.
func (m *memoryDatastoreStore) BackfillDeadlines(_ context.Context, _ db.RetentionScopes, _ int64) (int64, int64, error) {
	return 0, 0, nil
}

// ClearDeadlines withdraws the deadline from the selected scopes, the way
// the reconcile pass does.
func (m *memoryDatastoreStore) ClearDeadlines(_ context.Context, scopes db.RetentionScopes, limit int64) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if scopes.Empty() || limit <= 0 {
		return 0, 0, nil
	}
	var cleared int64
	for _, doc := range m.docs {
		if cleared >= limit {
			break
		}
		if doc.Meta.DeleteAfter == nil || !memoryScopeSelected(scopes, doc.Meta.Scope) {
			continue
		}
		// The issuance stamp goes with the deadline it describes,
		// mirrored from the real stores: a fake that kept it would let
		// a test pass against behaviour no backend has.
		doc.Meta.DeleteAfter = nil
		doc.Meta.IssuedAt = nil
		cleared++
	}
	return cleared, cleared, nil
}
