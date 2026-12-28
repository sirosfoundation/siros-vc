package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/internal/resourcereach"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/sqlstore"

	"github.com/jmoiron/sqlx"
	"go.opentelemetry.io/otel/codes"
)

const (
	datastoreSourceColumn = "d.authentic_source"
	datastoreScopeColumn  = "d.scope"
)

// SQLDatastoreColl is a SQL-backed implementation of DatastoreStore.
type SQLDatastoreColl struct {
	Service *Service
	db      *sqlx.DB
	dialect sqlstore.Dialect
}

// NewSQLDatastoreColl creates a SQL-backed DatastoreStore.
func NewSQLDatastoreColl(service *Service, db *sqlx.DB, dialect sqlstore.Dialect) *SQLDatastoreColl {
	return &SQLDatastoreColl{Service: service, db: db, dialect: dialect}
}

// sqlxExtQuerier is satisfied by both *sqlx.DB and *sqlx.Tx, so helper
// methods below work identically inside or outside a transaction.
type sqlxExtQuerier interface {
	SelectContext(ctx context.Context, dest any, query string, args ...any) error
	GetContext(ctx context.Context, dest any, query string, args ...any) error
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type datastoreRow struct {
	AuthenticSource        string                        `db:"authentic_source"`
	Scope                  string                        `db:"scope"`
	DocumentID             string                        `db:"document_id"`
	DocumentDataValidation sql.NullString                `db:"document_data_validation"`
	DocumentData           sqlstore.JSON[map[string]any] `db:"document_data"`
	ValidNotAfter          sql.NullTime                  `db:"valid_not_after"`
	DeleteAfter            sql.NullTime                  `db:"delete_after"`
	IssuedAt               sql.NullTime                  `db:"issued_at"`
	CreatedAt              time.Time                     `db:"created_at"`
}

func (row datastoreRow) toMeta() *model.MetaData {
	meta := &model.MetaData{
		AuthenticSource:           row.AuthenticSource,
		Scope:                     row.Scope,
		DocumentID:                row.DocumentID,
		DocumentDataValidationRef: row.DocumentDataValidation.String,
		CreatedAt:                 row.CreatedAt,
	}
	if row.ValidNotAfter.Valid {
		t := row.ValidNotAfter.Time
		meta.ValidNotAfter = &t
	}
	if row.DeleteAfter.Valid {
		t := row.DeleteAfter.Time
		meta.DeleteAfter = &t
	}
	if row.IssuedAt.Valid {
		t := row.IssuedAt.Time
		meta.IssuedAt = &t
	}
	return meta
}

type datastoreMetaRow struct {
	AuthenticSource        string         `db:"authentic_source"`
	Scope                  string         `db:"scope"`
	DocumentID             string         `db:"document_id"`
	DocumentDataValidation sql.NullString `db:"document_data_validation"`
	ValidNotAfter          sql.NullTime   `db:"valid_not_after"`
	DeleteAfter            sql.NullTime   `db:"delete_after"`
	IssuedAt               sql.NullTime   `db:"issued_at"`
	CreatedAt              time.Time      `db:"created_at"`
}

func (row datastoreMetaRow) toMeta() *model.MetaData {
	meta := &model.MetaData{
		AuthenticSource:           row.AuthenticSource,
		Scope:                     row.Scope,
		DocumentID:                row.DocumentID,
		DocumentDataValidationRef: row.DocumentDataValidation.String,
		CreatedAt:                 row.CreatedAt,
	}
	if row.ValidNotAfter.Valid {
		t := row.ValidNotAfter.Time
		meta.ValidNotAfter = &t
	}
	if row.DeleteAfter.Valid {
		t := row.DeleteAfter.Time
		meta.DeleteAfter = &t
	}
	if row.IssuedAt.Valid {
		t := row.IssuedAt.Time
		meta.IssuedAt = &t
	}
	return meta
}

// Count returns the (possibly approximate) number of documents in the datastore.
func (c *SQLDatastoreColl) Count(ctx context.Context) (int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:count")
	defer span.End()

	var count int64
	if err := c.db.GetContext(ctx, &count, "SELECT COUNT(*) FROM datastore"); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, err
	}
	return count, nil
}

func (c *SQLDatastoreColl) insertDocument(ctx context.Context, q sqlxExtQuerier, doc *model.CompleteDocument) error {
	query := c.dialect.Rebind(`INSERT INTO datastore
		(authentic_source, scope, document_id, document_data_validation, document_data, valid_not_after, delete_after, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)

	var validNotAfter sql.NullTime
	if doc.Meta.ValidNotAfter != nil {
		validNotAfter = sql.NullTime{Time: *doc.Meta.ValidNotAfter, Valid: true}
	}

	_, err := q.ExecContext(ctx, query,
		doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID,
		doc.Meta.DocumentDataValidationRef, sqlstore.JSON[map[string]any]{V: doc.DocumentData},
		validNotAfter, nullTime(doc.Meta.DeleteAfter), doc.Meta.CreatedAt,
	)
	return err
}

// identityMappingRowsValues builds the "(?, ?, ?, ?), (?, ?, ?, ?), ..."
// placeholder list and matching args for a multi-row insert into
// datastore_identity_mapping, one row per id in identityMappingIDs.
func identityMappingRowsValues(authenticSource, scope, documentID string, identityMappingIDs []string) (string, []any) {
	placeholders := make([]string, 0, len(identityMappingIDs))
	args := make([]any, 0, len(identityMappingIDs)*4)
	for _, id := range identityMappingIDs {
		placeholders = append(placeholders, "(?, ?, ?, ?)")
		args = append(args, authenticSource, scope, documentID, id)
	}
	return strings.Join(placeholders, ", "), args
}

// dedupeStrings returns ids with duplicates removed, preserving the order
// of first occurrence.
func dedupeStrings(ids []string) []string {
	seen := make(map[string]struct{}, len(ids))
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}

func (c *SQLDatastoreColl) insertIdentityMappings(ctx context.Context, q sqlxExtQuerier, meta *model.MetaData, identityMappingIDs []string) error {
	if len(identityMappingIDs) == 0 {
		return nil
	}
	// The table's primary key is (authentic_source, scope, document_id,
	// identity_mapping_id); model.CompleteDocument doesn't validate
	// identityMappingIDs is duplicate-free, and Mongo's array field happily
	// stores duplicate entries. Dedupe (first occurrence wins) before
	// building the VALUES list so a caller-supplied duplicate doesn't turn
	// into a constraint-violation error the Mongo backend would never hit
	// for the exact same input.
	identityMappingIDs = dedupeStrings(identityMappingIDs)
	values, args := identityMappingRowsValues(meta.AuthenticSource, meta.Scope, meta.DocumentID, identityMappingIDs)
	query := c.dialect.Rebind(fmt.Sprintf(
		`INSERT INTO datastore_identity_mapping (authentic_source, scope, document_id, identity_mapping_id) VALUES %s`,
		values,
	))
	_, err := q.ExecContext(ctx, query, args...)
	return err
}

// Save saves one document to the generic collection.
func (c *SQLDatastoreColl) Save(ctx context.Context, doc *model.CompleteDocument) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:save")
	defer span.End()

	if err := helpers.Check(ctx, c.Service.cfg, doc, c.Service.log); err != nil {
		return err
	}
	doc.Meta.CreatedAt = time.Now().UTC()
	if err := stampDeletionDeadline(c.Service.cfg, doc); err != nil {
		return err
	}

	tx, err := c.db.BeginTxx(ctx, nil)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if err := c.insertDocument(ctx, tx, doc); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if err := c.insertIdentityMappings(ctx, tx, doc.Meta, doc.IdentityMappingIDs); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if err := tx.Commit(); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// SaveMany saves multiple documents to the generic collection.
func (c *SQLDatastoreColl) SaveMany(ctx context.Context, docs []*model.CompleteDocument) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:saveMany")
	defer span.End()

	now := time.Now().UTC()
	for _, doc := range docs {
		if err := helpers.Check(ctx, c.Service.cfg, doc, c.Service.log); err != nil {
			return err
		}
		doc.Meta.CreatedAt = now
		if err := stampDeletionDeadline(c.Service.cfg, doc); err != nil {
			return err
		}
	}

	tx, err := c.db.BeginTxx(ctx, nil)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	for _, doc := range docs {
		if err := c.insertDocument(ctx, tx, doc); err != nil {
			span.SetStatus(codes.Error, err.Error())
			return err
		}
		if err := c.insertIdentityMappings(ctx, tx, doc.Meta, doc.IdentityMappingIDs); err != nil {
			span.SetStatus(codes.Error, err.Error())
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

func (c *SQLDatastoreColl) documentExists(ctx context.Context, q sqlxExtQuerier, authenticSource, scope, documentID string) (bool, error) {
	query := c.dialect.Rebind(`SELECT 1 FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ?`)
	var exists int
	err := q.GetContext(ctx, &exists, query, authenticSource, scope, documentID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// documentExistsForUpdate answers the same question as documentExists and
// holds the row for the rest of the caller's transaction.
//
// Replace needs the lock, not just the answer. datastore_identity_mapping
// has a foreign key onto datastore, and Replace rewrites the mappings
// after checking that the parent is there; a retention sweep deleting the
// parent between the two leaves the insert violating that key, which
// surfaces as an import failure rather than the no-op Replace promises
// for a key that has gone. A locking read either holds the parent until
// the replacement commits, or - the sweep got there first - returns no
// row, which is the no-op.
//
// FOR UPDATE reads current data on both dialects rather than the
// transaction's snapshot, so MariaDB's REPEATABLE READ cannot answer from
// a snapshot the sweep has already invalidated.
func (c *SQLDatastoreColl) documentExistsForUpdate(ctx context.Context, q sqlxExtQuerier, authenticSource, scope, documentID string) (bool, error) {
	query := c.dialect.Rebind(`SELECT 1 FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ? FOR UPDATE`)
	var exists int
	err := q.GetContext(ctx, &exists, query, authenticSource, scope, documentID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// AddIdentity adds document identity.
func (c *SQLDatastoreColl) AddIdentity(ctx context.Context, query *AddIdentityQuery) error {
	ok, err := c.documentExists(ctx, c.db, query.AuthenticSource, query.Scope, query.DocumentID)
	if err != nil {
		return err
	}
	if !ok {
		return helpers.ErrNoDocumentFound
	}
	if len(query.IdentityMappingIDs) == 0 {
		return nil
	}

	// Single multi-row upsert (insert-if-absent per id, matching Mongo's
	// $addToSet semantics): one round-trip and one atomic statement, rather
	// than one INSERT per id, which was both N round-trips and non-atomic
	// (a failure partway through would leave a subset of ids inserted).
	// Dedupe first: model.CompleteDocument doesn't validate
	// IdentityMappingIDs is duplicate-free, and a caller-supplied duplicate
	// would otherwise still do unnecessary work in the same INSERT (or, on
	// backends where ON CONFLICT/ON DUPLICATE KEY can't cleanly resolve two
	// identical rows in one statement, fail).
	identityMappingIDs := dedupeStrings(query.IdentityMappingIDs)
	values, args := identityMappingRowsValues(query.AuthenticSource, query.Scope, query.DocumentID, identityMappingIDs)
	q := c.dialect.Rebind(fmt.Sprintf(
		`INSERT INTO datastore_identity_mapping (authentic_source, scope, document_id, identity_mapping_id) VALUES %s %s`,
		values,
		c.dialect.UpsertClause([]string{"authentic_source", "scope", "document_id", "identity_mapping_id"}, nil),
	))
	_, err = c.db.ExecContext(ctx, q, args...)
	return err
}

// DeleteIdentity deletes identity in document.
func (c *SQLDatastoreColl) DeleteIdentity(ctx context.Context, query *DeleteIdentityQuery) error {
	ok, err := c.documentExists(ctx, c.db, query.AuthenticSource, query.Scope, query.DocumentID)
	if err != nil {
		return err
	}
	if !ok {
		return helpers.ErrNoDocumentFound
	}

	sqlQuery := c.dialect.Rebind(`DELETE FROM datastore_identity_mapping
		WHERE authentic_source = ? AND scope = ? AND document_id = ? AND identity_mapping_id = ?`)
	_, err = c.db.ExecContext(ctx, sqlQuery, query.AuthenticSource, query.Scope, query.DocumentID, query.AuthenticSourcePersonID)
	return err
}

// Delete deletes a document. Mirrors Mongo's Delete: silently succeeds even
// if nothing matched.
func (c *SQLDatastoreColl) Delete(ctx context.Context, doc *model.MetaData) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:delete")
	defer span.End()

	query := c.dialect.Rebind(`DELETE FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ?`)
	if _, err := c.db.ExecContext(ctx, query, doc.AuthenticSource, doc.Scope, doc.DocumentID); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// Get returns the matching document, or an error if none exists.
func (c *SQLDatastoreColl) Get(ctx context.Context, meta *model.MetaData) (*model.Document, error) {
	query := c.dialect.Rebind(`SELECT authentic_source, scope, document_id, document_data_validation, document_data, valid_not_after, delete_after, issued_at, created_at
		FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ?`)

	var row datastoreRow
	if err := c.db.GetContext(ctx, &row, query, meta.AuthenticSource, meta.Scope, meta.DocumentID); err != nil {
		return nil, err
	}

	return &model.Document{Meta: row.toMeta(), DocumentData: row.DocumentData.V}, nil
}

// fetchIdentityMappingIDs returns all identity_mapping_id values for a given document key, sorted.
func (c *SQLDatastoreColl) fetchIdentityMappingIDs(ctx context.Context, q sqlxExtQuerier, authenticSource, scope, documentID string) ([]string, error) {
	query := c.dialect.Rebind(`SELECT identity_mapping_id FROM datastore_identity_mapping
		WHERE authentic_source = ? AND scope = ? AND document_id = ? ORDER BY identity_mapping_id`)
	var ids []string
	if err := q.SelectContext(ctx, &ids, query, authenticSource, scope, documentID); err != nil {
		return nil, err
	}
	return ids, nil
}

func (c *SQLDatastoreColl) toCompleteDocument(ctx context.Context, row datastoreRow) (*model.CompleteDocument, error) {
	ids, err := c.fetchIdentityMappingIDs(ctx, c.db, row.AuthenticSource, row.Scope, row.DocumentID)
	if err != nil {
		return nil, err
	}
	return &model.CompleteDocument{
		Meta:               row.toMeta(),
		IdentityMappingIDs: ids,
		DocumentData:       row.DocumentData.V,
	}, nil
}

// documentKey identifies one datastore row by its natural key.
type documentKey struct {
	AuthenticSource string
	Scope           string
	DocumentID      string
}

// fetchIdentityMappingIDsBatch returns every row's identity_mapping_ids in a
// single query, keyed by documentKey - used instead of calling
// fetchIdentityMappingIDs once per row (an N+1 query pattern) when a caller
// already has a whole result set of rows to resolve at once.
func (c *SQLDatastoreColl) fetchIdentityMappingIDsBatch(ctx context.Context, q sqlxExtQuerier, rows []datastoreRow) (map[documentKey][]string, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(rows))
	args := make([]any, 0, len(rows)*3)
	for i, row := range rows {
		placeholders[i] = "(?, ?, ?)"
		args = append(args, row.AuthenticSource, row.Scope, row.DocumentID)
	}
	query := c.dialect.Rebind(fmt.Sprintf(
		`SELECT authentic_source, scope, document_id, identity_mapping_id FROM datastore_identity_mapping
		WHERE (authentic_source, scope, document_id) IN (%s) ORDER BY document_id, identity_mapping_id`,
		strings.Join(placeholders, ", "),
	))
	var mappingRows []struct {
		AuthenticSource   string `db:"authentic_source"`
		Scope             string `db:"scope"`
		DocumentID        string `db:"document_id"`
		IdentityMappingID string `db:"identity_mapping_id"`
	}
	if err := q.SelectContext(ctx, &mappingRows, query, args...); err != nil {
		return nil, err
	}
	result := make(map[documentKey][]string, len(rows))
	for _, r := range mappingRows {
		key := documentKey{AuthenticSource: r.AuthenticSource, Scope: r.Scope, DocumentID: r.DocumentID}
		result[key] = append(result[key], r.IdentityMappingID)
	}
	return result, nil
}

// toCompleteDocumentsBatch is toCompleteDocument for a whole result set at
// once: one batched identity-mapping query instead of one per row.
func (c *SQLDatastoreColl) toCompleteDocumentsBatch(ctx context.Context, rows []datastoreRow) ([]*model.CompleteDocument, error) {
	idsByKey, err := c.fetchIdentityMappingIDsBatch(ctx, c.db, rows)
	if err != nil {
		return nil, err
	}
	docs := make([]*model.CompleteDocument, len(rows))
	for i, row := range rows {
		key := documentKey{AuthenticSource: row.AuthenticSource, Scope: row.Scope, DocumentID: row.DocumentID}
		docs[i] = &model.CompleteDocument{
			Meta:               row.toMeta(),
			IdentityMappingIDs: idsByKey[key],
			DocumentData:       row.DocumentData.V,
		}
	}
	return docs, nil
}

// GetByIdentity returns matching documents for a scope where any of the
// document's identity mappings match the provided identifier.
func (c *SQLDatastoreColl) GetByIdentity(ctx context.Context, scope, identityMappingID string) (map[string]*model.CompleteDocument, error) {
	query := c.dialect.Rebind(`SELECT d.authentic_source, d.scope, d.document_id, d.document_data_validation, d.document_data, d.valid_not_after, d.delete_after, d.issued_at, d.created_at
		FROM datastore d
		JOIN datastore_identity_mapping m
			ON d.authentic_source = m.authentic_source AND d.scope = m.scope AND d.document_id = m.document_id
		WHERE d.scope = ? AND m.identity_mapping_id = ?
		  AND (d.valid_not_after IS NULL OR d.valid_not_after > ?)`)

	var rows []datastoreRow
	if err := c.db.SelectContext(ctx, &rows, query, scope, identityMappingID, time.Now().UTC()); err != nil {
		return nil, err
	}

	completeDocs, err := c.toCompleteDocumentsBatch(ctx, rows)
	if err != nil {
		return nil, err
	}
	docs := make(map[string]*model.CompleteDocument, len(completeDocs))
	for _, doc := range completeDocs {
		docs[doc.Meta.AuthenticSource] = doc
	}
	return docs, nil
}

// sqlWhere collects WHERE conditions with their positional arguments. Every
// string column of the schema has a byte-exact collation, so "=" compares bytes
// on each backend.
type sqlWhere struct {
	conditions []string
	args       []any
}

// selected adds the equality condition of a selected value.
func (w *sqlWhere) selected(column, value string) {
	if value != "" {
		w.conditions = append(w.conditions, column+" = ?")
		w.args = append(w.args, value)
	}
}

// withinReach adds the pair condition of reach. It returns false when reach
// matches no document.
func (w *sqlWhere) withinReach(reach resourcereach.Reach, sourceColumn, scopeColumn string) bool {
	if reach.Everything() {
		return true
	}
	pairs := reach.Pairs()
	if len(pairs) == 0 {
		return false
	}
	anyPair := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		var clause []string
		if value, exact := pair.AuthenticSource.Exact(); exact {
			clause = append(clause, sourceColumn+" = ?")
			w.args = append(w.args, value)
		}
		if value, exact := pair.Scope.Exact(); exact {
			clause = append(clause, scopeColumn+" = ?")
			w.args = append(w.args, value)
		}
		anyPair = append(anyPair, "("+strings.Join(clause, " AND ")+")")
	}
	w.conditions = append(w.conditions, "("+strings.Join(anyPair, " OR ")+")")
	return true
}

// datastoreWhere adds the conditions of the selected values and the reach.
func (c *SQLDatastoreColl) datastoreWhere(where *sqlWhere, source, scope string, reach resourcereach.Reach) bool {
	where.selected("d.authentic_source", source)
	where.selected("d.scope", scope)
	return where.withinReach(reach, "d.authentic_source", "d.scope")
}

// List returns matching document metadata, filtered by identity mapping and
// optionally authentic_source/scope, within the reach.
func (c *SQLDatastoreColl) List(ctx context.Context, query *ListQuery) ([]*model.DocumentList, error) {
	if err := helpers.Check(ctx, c.Service.cfg, query, c.Service.log); err != nil {
		return nil, err
	}

	where := sqlWhere{conditions: []string{"m.identity_mapping_id = ?"}, args: []any{query.IdentityMappingID}}
	if !c.datastoreWhere(&where, query.AuthenticSource, query.Scope, query.Reach) {
		return []*model.DocumentList{}, nil
	}

	sqlQuery := c.dialect.Rebind(fmt.Sprintf(
		`SELECT d.authentic_source, d.scope, d.document_id, d.document_data_validation, d.valid_not_after, d.delete_after, d.issued_at, d.created_at
		 FROM datastore d
		 JOIN datastore_identity_mapping m
			ON d.authentic_source = m.authentic_source AND d.scope = m.scope AND d.document_id = m.document_id
		 WHERE %s`,
		strings.Join(where.conditions, " AND "),
	))

	var rows []datastoreMetaRow
	if err := c.db.SelectContext(ctx, &rows, sqlQuery, where.args...); err != nil {
		return nil, err
	}

	res := make([]*model.DocumentList, len(rows))
	for i, row := range rows {
		res[i] = &model.DocumentList{Meta: row.toMeta()}
	}
	return res, nil
}

// Replace replaces one document, including its full set of identity
// mappings, matching by natural key. It keeps the stored created_at and does
// nothing when no document matches.
func (c *SQLDatastoreColl) Replace(ctx context.Context, doc *model.CompleteDocument) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:replace")
	defer span.End()

	// Validate before overwriting, mirroring Save: a malformed fixture must not
	// replace a valid existing record and make it unissuable.
	if err := helpers.Check(ctx, c.Service.cfg, doc, c.Service.log); err != nil {
		return err
	}

	tx, err := c.db.BeginTxx(ctx, nil)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	ok, err := c.documentExistsForUpdate(ctx, tx, doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if !ok {
		return nil
	}

	var validNotAfter sql.NullTime
	if doc.Meta.ValidNotAfter != nil {
		validNotAfter = sql.NullTime{Time: *doc.Meta.ValidNotAfter, Valid: true}
	}
	if err := stampDeletionDeadline(c.Service.cfg, doc); err != nil {
		return err
	}
	// issued_at is cleared with the deadline it ordered: this is new
	// content, and what was issued was the content it replaced. Leaving
	// the old stamp would make the replacement's first issuance look
	// like a stale one and refuse it.
	updateQuery := c.dialect.Rebind(`UPDATE datastore SET document_data_validation = ?, document_data = ?, valid_not_after = ?, delete_after = ?, issued_at = NULL
		WHERE authentic_source = ? AND scope = ? AND document_id = ?`)
	if _, err := tx.ExecContext(ctx, updateQuery,
		doc.Meta.DocumentDataValidationRef, sqlstore.JSON[map[string]any]{V: doc.DocumentData}, validNotAfter,
		nullTime(doc.Meta.DeleteAfter),
		doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID,
	); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}

	deleteQuery := c.dialect.Rebind(`DELETE FROM datastore_identity_mapping WHERE authentic_source = ? AND scope = ? AND document_id = ?`)
	if _, err := tx.ExecContext(ctx, deleteQuery, doc.Meta.AuthenticSource, doc.Meta.Scope, doc.Meta.DocumentID); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if err := c.insertIdentityMappings(ctx, tx, doc.Meta, doc.IdentityMappingIDs); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}

	if err := tx.Commit(); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	c.Service.log.Info("updated document", "document_id", doc.Meta.DocumentID)
	return nil
}

// GetByKey retrieves a document by its natural key (authentic_source, scope, document_id).
func (c *SQLDatastoreColl) GetByKey(ctx context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:getDocumentByKey")
	defer span.End()

	doc, err := c.GetByKeyIncludingExpired(ctx, authenticSource, scope, documentID)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	// Checked here rather than in the WHERE clause because this reads one
	// document by key: a filtered-out row and a missing row are the same
	// sql.ErrNoRows to the caller, and it deserves to know which.
	//
	// The comparison uses the application's clock, as GetByIdentity's
	// bound parameter does, so the two reads agree about "now" whichever
	// way the database's own clock is set.
	if doc.Meta.ExpiredAt(time.Now().UTC()) {
		return nil, helpers.ErrDocumentExpired
	}
	return doc, nil
}

// GetByKeyIncludingExpired retrieves a document by its natural key whether or
// not it has expired.
func (c *SQLDatastoreColl) GetByKeyIncludingExpired(ctx context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:getDocumentByKeyIncludingExpired")
	defer span.End()

	query := c.dialect.Rebind(`SELECT authentic_source, scope, document_id, document_data_validation, document_data, valid_not_after, delete_after, issued_at, created_at
		FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ?`)

	var row datastoreRow
	if err := c.db.GetContext(ctx, &row, query, authenticSource, scope, documentID); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}
	return c.toCompleteDocument(ctx, row)
}

// DeleteByKey deletes a document by its natural key (authentic_source, scope, document_id).
func (c *SQLDatastoreColl) DeleteByKey(ctx context.Context, authenticSource, scope, documentID string) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:deleteDocumentByKey")
	defer span.End()

	query := c.dialect.Rebind(`DELETE FROM datastore WHERE authentic_source = ? AND scope = ? AND document_id = ?`)
	result, err := c.db.ExecContext(ctx, query, authenticSource, scope, documentID)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if n == 0 {
		return helpers.ErrNoDocumentFound
	}
	return nil
}

// Search returns documents matching a text search or filters, with a limit.
// The document_data.* text search is a known perf tradeoff vs Mongo's
// regex-across-BSON: neither Postgres nor MariaDB can cheaply full-text
// index arbitrary, unschema'd JSON keys without knowing them in advance.
func (c *SQLDatastoreColl) Search(ctx context.Context, query *SearchDocumentsQuery) ([]*model.CompleteDocument, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:searchDocuments")
	defer span.End()

	where := sqlWhere{}
	if !c.datastoreWhere(&where, query.AuthenticSource, query.Scope, query.Reach) {
		return []*model.CompleteDocument{}, nil
	}
	conditions, args := where.conditions, where.args

	if query.Search != "" {
		term := "%" + escapeLike(query.Search) + "%"
		searchCols := []string{
			"d.document_id",
			datastoreSourceColumn,
			datastoreScopeColumn,
			c.dialect.JSONTextExtract("d.document_data", "family_name"),
			c.dialect.JSONTextExtract("d.document_data", "given_name"),
			c.dialect.JSONTextExtract("d.document_data", "email"),
			c.dialect.JSONTextExtract("d.document_data", "birthdate"),
		}
		orClauses := make([]string, 0, len(searchCols)+1)
		for _, col := range searchCols {
			orClauses = append(orClauses, c.dialect.CaseInsensitiveLike(col))
			args = append(args, term)
		}
		orClauses = append(orClauses, `EXISTS (
			SELECT 1 FROM datastore_identity_mapping m
			WHERE m.authentic_source = d.authentic_source AND m.scope = d.scope AND m.document_id = d.document_id
			AND `+c.dialect.CaseInsensitiveLike("m.identity_mapping_id")+`
		)`)
		args = append(args, term)
		conditions = append(conditions, "("+strings.Join(orClauses, " OR ")+")")
	}

	limit := int64(50)
	if query.Limit > 0 && query.Limit <= 200 {
		limit = query.Limit
	}

	whereClause := "1=1"
	if len(conditions) > 0 {
		whereClause = strings.Join(conditions, " AND ")
	}
	sqlQuery := c.dialect.Rebind(fmt.Sprintf(
		`SELECT d.authentic_source, d.scope, d.document_id, d.document_data_validation, d.document_data, d.valid_not_after, d.delete_after, d.issued_at, d.created_at
		 FROM datastore d WHERE %s ORDER BY d.created_at DESC LIMIT ?`,
		whereClause,
	))
	args = append(args, limit)

	var rows []datastoreRow
	if err := c.db.SelectContext(ctx, &rows, sqlQuery, args...); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	res, err := c.toCompleteDocumentsBatch(ctx, rows)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}
	return res, nil
}

// ListAuthenticSources returns all unique authentic_source values in the datastore.
func (c *SQLDatastoreColl) ListAuthenticSources(ctx context.Context) ([]string, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:listAuthenticSources")
	defer span.End()

	var results []string
	query := "SELECT DISTINCT authentic_source FROM datastore ORDER BY authentic_source"
	if err := c.db.SelectContext(ctx, &results, query); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}
	return results, nil
}

// nullTime turns an optional timestamp into the nullable column value.
func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

// MarkIssued recomputes a document's deletion deadline now that an issuance
// has completed. It does nothing when the scope's retention has no
// on_issuance rule.
func (c *SQLDatastoreColl) MarkIssued(ctx context.Context, meta *model.MetaData, issuance Issuance) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:markIssued")
	defer span.End()

	// Asked before the read: under the default - on_expiry - and under
	// indefinite there is nothing an issuance can answer, and the
	// document load below is then pure cost on every successful
	// credential response.
	if issuanceRule, err := scopeHasIssuanceRule(c.Service.cfg, meta.Scope); err != nil || !issuanceRule {
		return err
	}

	stored, err := c.GetByKeyIncludingExpired(ctx, meta.AuthenticSource, meta.Scope, meta.DocumentID)
	if err != nil {
		return err
	}
	deadline, err := deletionDeadline(c.Service.cfg, stored.Meta, &issuance)
	if err != nil {
		return err
	}
	if deadline == nil {
		return nil
	}

	// The document's validity is repeated from the read, so a replacement
	// written between the two statements is not given a deadline computed
	// from the content it replaced. It does not make the update exact: a
	// replacement carrying the same validity still matches, because this
	// key is all an issuance carries. Narrowing that further needs a
	// revision carried through the issuance cache, which is issue #155.
	//
	// The args are built in the statement's placeholder order, which the
	// SET clause below opens: delete_after, then issued_at, then the key,
	// then the validity guard, and the deadline comparison last.
	issuedAt := issuance.At.UTC()
	guard, args := "valid_not_after IS NULL", []any{nullTime(deadline), issuedAt, meta.AuthenticSource, meta.Scope, meta.DocumentID}
	if stored.Meta.ValidNotAfter != nil {
		guard = "valid_not_after = ?"
		args = append(args, stored.Meta.ValidNotAfter.UTC())
	}
	// issued_at is what the deadline is held against, and the deadline
	// itself does the ordering.
	//
	// A document that has never been issued carries the expiry-only
	// deadline its save stamped, and the first issuance is entitled to
	// move it EARLIER: retention takes the earliest deadline any rule
	// produces, so under "on_issuance+7D, on_expiry+30D" the issuance
	// rule wins. A guard that only let the deadline move later refused
	// exactly that and disabled the on_issuance rule outright.
	//
	// Once it HAS been issued the deadline only moves later, because the
	// deadline is a promise made to a live authorization context. Two
	// contexts can hold one document: an issuance at 12:00 whose context
	// runs to 12:15, and another at 12:01 whose context runs to 12:05.
	// The second is the later issuance and still must not pull deletion
	// in front of the first context's horizon. Ordering on issued_at
	// alone did exactly that; comparing the deadlines keeps the furthest
	// promise, and refuses the stale issuance that reads early and lands
	// late for the same reason.
	//
	// A null deadline is not a promise - the scope was indefinite, or a
	// reconcile pass withdrew it - so an issuance may install one.
	//
	// Holding an existing deadline against a new one is safe only
	// because the validity is repeated above: the on_expiry half of the
	// answer is computed from valid_not_after, so a document whose
	// expiry moved is excluded here rather than kept past it.
	args = append(args, deadline.UTC())
	query := c.dialect.Rebind(`UPDATE datastore SET delete_after = ?, issued_at = ?
		WHERE authentic_source = ? AND scope = ? AND document_id = ?
		  AND ` + guard + `
		  AND (issued_at IS NULL OR delete_after IS NULL OR delete_after < ?)`)
	res, err := c.db.ExecContext(ctx, query, args...)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		// Either the document changed under the issuance - its own
		// write stamped whatever its content now calls for - or it
		// already carries a deadline at least this late.
		return nil
	}
	c.Service.log.Info("document scheduled for deletion after issuance",
		"authentic_source", meta.AuthenticSource, "scope", meta.Scope,
		"document_id", meta.DocumentID, "delete_after", deadline.Format(time.RFC3339))
	return nil
}

// SweepExpired removes documents whose deletion deadline has passed, and
// reports how many went and how many it selected. Only the selection says
// whether there is more to do; see the interface.
//
// Bounded to retentionSweepBatch rows a call so a backlog is worked off
// over several passes rather than in one statement holding locks over every
// due row. The subquery is wrapped in a derived table because MariaDB
// refuses to read the table being deleted from directly.
func (c *SQLDatastoreColl) SweepExpired(ctx context.Context, now time.Time, scopes RetentionScopes) (int64, int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:sweepExpired")
	defer span.End()

	// No scope to sweep deletes nothing. The empty selection is what a
	// deployment with no retention configured produces, and reading it as
	// "unfiltered" would turn that into a sweep of everything stamped.
	if scopes.Empty() {
		return 0, 0, nil
	}
	// now binds ahead of the scope names: it is the first placeholder in
	// the statement below, and the filter's own go after it.
	scopeFilter, scopeArgs := sqlScopeFilter(scopes)
	args := append(append([]any{now}, scopeArgs...), retentionSweepBatch)

	// Read the due keys first so each deletion can be named. A document
	// leaving the datastore without an operator asking has to be
	// accountable afterwards: an aggregate count cannot answer "where did
	// this document go", and a count of zero cannot be told apart from a
	// document that was never imported.
	listQuery := c.dialect.Rebind(`SELECT authentic_source, scope, document_id, delete_after
		FROM datastore
		WHERE delete_after IS NOT NULL AND delete_after <= ?` + scopeFilter + `
		ORDER BY delete_after
		LIMIT ?`)
	rows, err := c.db.QueryContext(ctx, listQuery, args...)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	type dueDoc struct {
		authenticSource, scope, documentID string
		deleteAfter                        sql.NullTime
	}
	var due []dueDoc
	for rows.Next() {
		var d dueDoc
		if err := rows.Scan(&d.authenticSource, &d.scope, &d.documentID, &d.deleteAfter); err != nil {
			rows.Close()
			span.SetStatus(codes.Error, err.Error())
			return 0, 0, err
		}
		due = append(due, d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	rows.Close()
	selected := int64(len(due))
	if selected == 0 {
		return 0, 0, nil
	}

	var deleted int64
	for _, d := range due {
		// delete_after is repeated in the DELETE, not just in the
		// SELECT that chose the key. Postgres re-evaluates the WHERE
		// clause after waiting for a concurrent writer's lock, so a
		// replacement or a re-issuance that pushed the deadline into
		// the future between the two statements keeps the row instead
		// of losing to a decision taken before the change.
		delQuery := c.dialect.Rebind(`DELETE FROM datastore
			WHERE authentic_source = ? AND scope = ? AND document_id = ?
			  AND delete_after IS NOT NULL AND delete_after <= ?`)
		res, err := c.db.ExecContext(ctx, delQuery, d.authenticSource, d.scope, d.documentID, now)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return deleted, selected, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return deleted, selected, err
		}
		if n == 0 {
			// Its deadline moved, or another replica took it.
			continue
		}
		deleted += n
		c.Service.log.Info("retention removed a document past its deletion deadline",
			"authentic_source", d.authenticSource, "scope", d.scope,
			"document_id", d.documentID, "delete_after", d.deleteAfter.Time.Format(time.RFC3339))
	}
	return deleted, selected, nil
}

// BackfillDeadlines stamps a deletion deadline on documents that have a
// valid_not_after but no deadline yet. See DatastoreStore.
func (c *SQLDatastoreColl) BackfillDeadlines(ctx context.Context, scopes RetentionScopes, limit int64) (int64, int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:backfillDeadlines")
	defer span.End()

	if scopes.Empty() || limit <= 0 {
		return 0, 0, nil
	}

	// Built from the selection rather than interpolated from the scope
	// names: the names are configuration, but they still only ever reach
	// the statement as bound parameters.
	scopeFilter, args := sqlScopeFilter(scopes)
	args = append(args, limit)

	listQuery := c.dialect.Rebind(`SELECT authentic_source, scope, document_id, valid_not_after
		FROM datastore
		WHERE delete_after IS NULL AND valid_not_after IS NOT NULL` + scopeFilter + `
		ORDER BY valid_not_after
		LIMIT ?`)
	rows, err := c.db.QueryContext(ctx, listQuery, args...)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	type pending struct {
		authenticSource, scope, documentID string
		validNotAfter                      sql.NullTime
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.authenticSource, &p.scope, &p.documentID, &p.validNotAfter); err != nil {
			rows.Close()
			span.SetStatus(codes.Error, err.Error())
			return 0, 0, err
		}
		todo = append(todo, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	rows.Close()

	selected := int64(len(todo))
	var stamped int64
	for _, p := range todo {
		if !p.validNotAfter.Valid {
			continue
		}
		validNotAfter := p.validNotAfter.Time.UTC()
		meta := &model.MetaData{Scope: p.scope, ValidNotAfter: &validNotAfter}
		deadline, err := deletionDeadline(c.Service.cfg, meta, nil)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return stamped, selected, err
		}
		if deadline == nil {
			continue
		}
		// Both the absent deadline and the validity it was computed
		// from are repeated, so a write between the two statements is
		// never overwritten with a deadline derived from what the
		// document used to hold. Without the second, a replacement
		// that dropped valid_not_after would be given the old expiry
		// and swept.
		updQuery := c.dialect.Rebind(`UPDATE datastore SET delete_after = ?
			WHERE authentic_source = ? AND scope = ? AND document_id = ?
			  AND delete_after IS NULL AND valid_not_after = ?`)
		res, err := c.db.ExecContext(ctx, updQuery, nullTime(deadline),
			p.authenticSource, p.scope, p.documentID, p.validNotAfter.Time)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return stamped, selected, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return stamped, selected, err
		}
		stamped += n
	}
	return stamped, selected, nil
}

// ClearDeadlines withdraws the deletion deadline from documents in scopes
// whose retention is now indefinite.
//
// Bounded and keyed the same way as the sweep rather than done in one
// statement: the deadline is cleared a batch at a time so a large
// datastore is worked through over several passes instead of one UPDATE
// holding locks over every stamped row, and LIMIT on an UPDATE is MariaDB
// syntax that Postgres does not take.
func (c *SQLDatastoreColl) ClearDeadlines(ctx context.Context, scopes RetentionScopes, limit int64) (int64, int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:sql:datastore:clearDeadlines")
	defer span.End()

	if scopes.Empty() || limit <= 0 {
		return 0, 0, nil
	}

	scopeFilter, args := sqlScopeFilter(scopes)
	args = append(args, limit)

	listQuery := c.dialect.Rebind(`SELECT authentic_source, scope, document_id
		FROM datastore
		WHERE delete_after IS NOT NULL` + scopeFilter + `
		ORDER BY delete_after
		LIMIT ?`)
	rows, err := c.db.QueryContext(ctx, listQuery, args...)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	type pending struct{ authenticSource, scope, documentID string }
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.authenticSource, &p.scope, &p.documentID); err != nil {
			rows.Close()
			span.SetStatus(codes.Error, err.Error())
			return 0, 0, err
		}
		todo = append(todo, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	rows.Close()

	selected := int64(len(todo))
	var cleared int64
	for _, p := range todo {
		if ctx.Err() != nil {
			return cleared, selected, ctx.Err()
		}
		// delete_after is repeated so a deadline stamped between the
		// select and this statement - by a write or an issuance that
		// read the configuration before it changed - is not silently
		// kept while its row is counted as cleared.
		//
		// issued_at goes with it, because it exists only to say that
		// the deadline beside it is a promise to a context, and the
		// withdrawal is what ends that promise. Left behind it would
		// outlive what it describes: a scope moved to "indefinite" and
		// later back to "on_issuance+7D, on_expiry+30D" is backfilled
		// with the expiry-only deadline, which the stale stamp then
		// stops the next issuance from shortening - the on_issuance
		// rule silently disabled on exactly the documents the round
		// trip touched.
		updQuery := c.dialect.Rebind(`UPDATE datastore SET delete_after = NULL, issued_at = NULL
			WHERE authentic_source = ? AND scope = ? AND document_id = ?
			  AND delete_after IS NOT NULL`)
		res, err := c.db.ExecContext(ctx, updQuery, p.authenticSource, p.scope, p.documentID)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return cleared, selected, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return cleared, selected, err
		}
		if n > 0 {
			c.Service.log.Info("deletion deadline withdrawn: the scope is kept indefinitely",
				"authentic_source", p.authenticSource, "scope", p.scope,
				"document_id", p.documentID)
		}
		cleared += n
	}
	return cleared, selected, nil
}

// sqlScopeFilter renders a scope selection as a predicate and its bound
// parameters. An "everything" selection with no exceptions adds nothing.
func sqlScopeFilter(scopes RetentionScopes) (string, []any) {
	names := scopes.Only
	op := " AND scope IN ("
	if scopes.All {
		names = scopes.Except
		op = " AND scope NOT IN ("
		if len(names) == 0 {
			return "", nil
		}
	}
	args := make([]any, 0, len(names)+1)
	for _, name := range names {
		args = append(args, name)
	}
	return op + strings.TrimSuffix(strings.Repeat("?,", len(names)), ",") + ")", args
}
