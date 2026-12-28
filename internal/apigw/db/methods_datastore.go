package db

import (
	"context"
	"regexp"
	"slices"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/internal/resourcereach"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.opentelemetry.io/otel/codes"
)

// DatastoreColl is the generic collection
type DatastoreColl struct {
	Service *Service
	Coll    *mongo.Collection
	log     *logger.Log
}

func (c *DatastoreColl) createIndex(ctx context.Context) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:createIndex")
	defer span.End()

	indexDocumentIDInAuthenticSourceUniq := mongo.IndexModel{
		Keys: bson.D{
			bson.E{Key: "meta.document_id", Value: 1},
			bson.E{Key: "meta.authentic_source", Value: 1},
			bson.E{Key: "meta.scope", Value: 1},
		},
		Options: options.Index().SetName("document_unique_within_namespace").SetUnique(true),
	}
	indexIdentityLookup := mongo.IndexModel{
		Keys: bson.D{
			bson.E{Key: "meta.scope", Value: 1},
			bson.E{Key: "identity_mapping_ids", Value: 1},
			bson.E{Key: "meta.authentic_source", Value: 1},
		},
		Options: options.Index().SetName("identity_lookup"),
	}
	// A plain index, deliberately NOT a TTL index.
	//
	// expireAfterSeconds 0 would have MongoDB expire each document at the
	// instant its own meta.delete_after names, which is the obvious
	// mechanism and was the first one here. It cannot be used: the TTL
	// monitor deletes inside the server, so the application never learns
	// which documents went. A deletion no operator asked for has to be
	// accountable afterwards, and a server-side expiry is exactly the
	// deletion nobody can account for.
	//
	// The sweep deletes through this index instead, naming every document
	// it removes. The index is what keeps that sweep's query cheap.
	//
	// meta.valid_not_after is the second key part for the backfill, which
	// reads the other end of the same index: the documents with no
	// deadline yet, in validity order, a batch at a time. On the leading
	// key alone that sort has no index behind it, so each batch sorts the
	// whole unstamped backlog again - draining N legacy documents sorts
	// them N/500 times. With the second key the batch is read in order
	// and the scan stops at the limit.
	indexDeleteAfter := mongo.IndexModel{
		Keys: bson.D{
			bson.E{Key: "meta.delete_after", Value: 1},
			bson.E{Key: "meta.valid_not_after", Value: 1},
		},
		Options: options.Index().SetName("datastore_delete_after"),
	}
	_, err := c.Coll.Indexes().CreateMany(ctx, []mongo.IndexModel{indexDocumentIDInAuthenticSourceUniq, indexIdentityLookup, indexDeleteAfter})
	if err != nil {
		return err
	}
	return nil
}

// Count returns the (possibly approximate) number of documents in the datastore.
func (c *DatastoreColl) Count(ctx context.Context) (int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:count")
	defer span.End()

	count, err := c.Coll.EstimatedDocumentCount(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, err
	}
	return count, nil
}

// Save saves one document to the generic collection
func (c *DatastoreColl) Save(ctx context.Context, doc *model.CompleteDocument) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:save")
	defer span.End()

	if err := helpers.Check(ctx, c.Service.cfg, doc, c.Service.log); err != nil {
		return err
	}

	doc.Meta.CreatedAt = time.Now().UTC()
	if err := stampDeletionDeadline(c.Service.cfg, doc); err != nil {
		return err
	}

	_, err := c.Coll.InsertOne(ctx, doc)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())

		return err
	}

	return nil
}

// SaveMany saves multiple documents to the generic collection using bulk insert
func (c *DatastoreColl) SaveMany(ctx context.Context, docs []*model.CompleteDocument) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:saveMany")
	defer span.End()

	now := time.Now().UTC()
	inserts := make([]any, 0, len(docs))
	for _, doc := range docs {
		if err := helpers.Check(ctx, c.Service.cfg, doc, c.Service.log); err != nil {
			return err
		}
		doc.Meta.CreatedAt = now
		if err := stampDeletionDeadline(c.Service.cfg, doc); err != nil {
			return err
		}
		inserts = append(inserts, doc)
	}

	_, err := c.Coll.InsertMany(ctx, inserts)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}

	return nil
}

// AddIdentityQuery is the query to add document identity
type AddIdentityQuery struct {
	AuthenticSource    string   `json:"authentic_source" bson:"authentic_source"`
	Scope              string   `json:"scope" bson:"scope"`
	DocumentID         string   `json:"document_id" bson:"document_id"`
	IdentityMappingIDs []string `json:"identity_mapping_ids" bson:"identity_mapping_ids"`
}

// AddIdentity adds document identity
func (c *DatastoreColl) AddIdentity(ctx context.Context, query *AddIdentityQuery) error {
	filter := bson.M{
		"meta.authentic_source": bson.M{"$eq": query.AuthenticSource},
		"meta.scope":            bson.M{"$eq": query.Scope},
		"meta.document_id":      bson.M{"$eq": query.DocumentID},
	}

	// This needs to make sure no duplicate authentic_source_person_id is added in the future
	update := bson.M{"$addToSet": bson.M{"identity_mapping_ids": bson.M{"$each": query.IdentityMappingIDs}}}

	result, err := c.Coll.UpdateOne(ctx, filter, update)
	if err != nil {
		return err
	}
	if result.MatchedCount == 0 {
		return helpers.ErrNoDocumentFound
	}

	return nil
}

// DeleteIdentityQuery is the query to delete identity in document
type DeleteIdentityQuery struct {
	AuthenticSource         string `json:"authentic_source" bson:"authentic_source"`
	Scope                   string `json:"scope" bson:"scope"`
	DocumentID              string `json:"document_id" bson:"document_id"`
	AuthenticSourcePersonID string `json:"authentic_source_person_id" bson:"authentic_source_person_id"`
}

// DeleteIdentity deletes identity in document
func (c *DatastoreColl) DeleteIdentity(ctx context.Context, query *DeleteIdentityQuery) error {
	filter := bson.M{
		"meta.authentic_source": bson.M{"$eq": query.AuthenticSource},
		"meta.scope":            bson.M{"$eq": query.Scope},
		"meta.document_id":      bson.M{"$eq": query.DocumentID},
	}

	update := bson.M{"$pull": bson.M{"identity_mapping_ids": query.AuthenticSourcePersonID}}
	result, err := c.Coll.UpdateOne(ctx, filter, update)
	if err != nil {
		return err
	}
	if result.MatchedCount == 0 {
		return helpers.ErrNoDocumentFound
	}
	return nil
}

// Delete deletes a document
func (c *DatastoreColl) Delete(ctx context.Context, doc *model.MetaData) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:delete")
	defer span.End()

	filter := bson.M{
		"meta.document_id":      bson.M{"$eq": doc.DocumentID},
		"meta.authentic_source": bson.M{"$eq": doc.AuthenticSource},
		"meta.scope":            bson.M{"$eq": doc.Scope},
	}
	_, err := c.Coll.DeleteOne(ctx, filter)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// Get return matching document if any, or error
func (c *DatastoreColl) Get(ctx context.Context, meta *model.MetaData) (*model.Document, error) {
	filter := bson.M{
		"meta.authentic_source": bson.M{"$eq": meta.AuthenticSource},
		"meta.scope":            bson.M{"$eq": meta.Scope},
		"meta.document_id":      bson.M{"$eq": meta.DocumentID},
	}
	opt := options.FindOne().SetProjection(bson.M{
		"meta":          1,
		"document_data": 1,
	})

	res := &model.CompleteDocument{}
	if err := c.Coll.FindOne(ctx, filter, opt).Decode(res); err != nil {
		return nil, err
	}

	reply := &model.Document{
		Meta:         res.Meta,
		DocumentData: res.DocumentData,
	}
	return reply, nil
}

// GetByIdentity returns matching documents for a scope where any of the document's identity_mapping_ids match the provided identifier.
func (c *DatastoreColl) GetByIdentity(ctx context.Context, scope, identityMappingID string) (map[string]*model.CompleteDocument, error) {
	filter := bson.M{
		"meta.scope":           bson.M{"$eq": scope},
		"identity_mapping_ids": bson.M{"$eq": identityMappingID},
		"$or":                  notExpiredAt(time.Now().UTC()),
	}

	c.log.Debug("GetByIdentity", "filter", filter)

	cursor, err := c.Coll.Find(ctx, filter)
	if err != nil {
		return nil, err
	}

	res := []*model.CompleteDocument{}
	if err := cursor.All(ctx, &res); err != nil {
		return nil, err
	}

	docs := make(map[string]*model.CompleteDocument, len(res))
	for _, doc := range res {
		docs[doc.Meta.AuthenticSource] = doc
	}

	return docs, nil
}

// datastoreFilter holds the equality condition of each selected value and the
// pair condition of reach. It returns false when reach matches no document.
func datastoreFilter(source, scope string, reach resourcereach.Reach) (bson.M, bool) {
	filter := bson.M{}
	if source != "" {
		filter["meta.authentic_source"] = bson.M{"$eq": source}
	}
	if scope != "" {
		filter["meta.scope"] = bson.M{"$eq": scope}
	}
	if reach.Everything() {
		return filter, true
	}
	pairs := reach.Pairs()
	if len(pairs) == 0 {
		return nil, false
	}
	anyPair := make(bson.A, 0, len(pairs))
	for _, pair := range pairs {
		clause := bson.M{}
		if value, exact := pair.AuthenticSource.Exact(); exact {
			clause["meta.authentic_source"] = bson.M{"$eq": value}
		}
		if value, exact := pair.Scope.Exact(); exact {
			clause["meta.scope"] = bson.M{"$eq": value}
		}
		anyPair = append(anyPair, clause)
	}
	filter["$and"] = bson.A{bson.M{"$or": anyPair}}
	return filter, true
}

// ListQuery is the query to get document list
type ListQuery struct {
	AuthenticSource   string `json:"authentic_source" bson:"authentic_source"`
	IdentityMappingID string `json:"identity_mapping_id" bson:"identity_mapping_id" validate:"required"`
	Scope             string `json:"scope" bson:"scope"`
	ValidFrom         int64  `json:"valid_from" bson:"valid_from"`
	ValidTo           int64  `json:"valid_to" bson:"valid_to"`

	// Reach bounds the result. Its zero value matches no document.
	Reach resourcereach.Reach `json:"-" bson:"-"`
}

// List return matching documents if any, or error
func (c *DatastoreColl) List(ctx context.Context, query *ListQuery) ([]*model.DocumentList, error) {
	if err := helpers.Check(ctx, c.Service.cfg, query, c.Service.log); err != nil {
		return nil, err
	}

	filter, matchable := datastoreFilter(query.AuthenticSource, query.Scope, query.Reach)
	if !matchable {
		return []*model.DocumentList{}, nil
	}

	filter["identity_mapping_ids"] = bson.M{"$eq": query.IdentityMappingID}

	cursor, err := c.Coll.Find(ctx, filter)
	if err != nil {
		return nil, err
	}

	res := []*model.DocumentList{}
	if err := cursor.All(ctx, &res); err != nil {
		return nil, err
	}

	return res, nil
}

// Replace replaces one document, matching by natural key. It keeps the stored
// created_at and does nothing when no document matches.
func (c *DatastoreColl) Replace(ctx context.Context, doc *model.CompleteDocument) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:replace")
	defer span.End()

	// Validate before overwriting, mirroring Save: a malformed fixture must not
	// replace a valid existing record and make it unissuable.
	if err := helpers.Check(ctx, c.Service.cfg, doc, c.Service.log); err != nil {
		return err
	}

	filter := bson.M{
		"meta.document_id":      bson.M{"$eq": doc.Meta.DocumentID},
		"meta.authentic_source": bson.M{"$eq": doc.Meta.AuthenticSource},
		"meta.scope":            bson.M{"$eq": doc.Meta.Scope},
	}

	if err := stampDeletionDeadline(c.Service.cfg, doc); err != nil {
		return err
	}

	// $literal stops the server evaluating caller strings such as "$meta.scope"
	// as field paths. The request's created_at is cleared because a stored
	// document without one leaves the literal's value in place.
	meta := *doc.Meta
	meta.CreatedAt = time.Time{}
	update := mongo.Pipeline{{{Key: "$replaceWith", Value: bson.M{"$mergeObjects": bson.A{
		bson.M{"$literal": doc},
		bson.M{"meta": bson.M{"$mergeObjects": bson.A{
			bson.M{"$literal": meta},
			bson.M{"created_at": "$meta.created_at"},
		}}},
	}}}}}

	_, err := c.Coll.UpdateOne(ctx, filter, update)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	c.log.Info("updated document", "document_id", doc.Meta.DocumentID)
	return nil
}

// GetByKey retrieves a document by its natural key (authentic_source, scope, document_id)
func (c *DatastoreColl) GetByKey(ctx context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:getDocumentByKey")
	defer span.End()

	res, err := c.GetByKeyIncludingExpired(ctx, authenticSource, scope, documentID)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	// Checked here rather than in the query because this reads one
	// document by key: a filtered-out document and a missing one are the
	// same empty result to the driver, and the caller deserves to know
	// which. Reading through the unfiltered method keeps one query for
	// the natural key instead of two copies of it.
	if res.Meta.ExpiredAt(time.Now().UTC()) {
		return nil, helpers.ErrDocumentExpired
	}

	return res, nil
}

// GetByKeyIncludingExpired retrieves a document by its natural key whether or
// not it has expired.
func (c *DatastoreColl) GetByKeyIncludingExpired(ctx context.Context, authenticSource, scope, documentID string) (*model.CompleteDocument, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:getDocumentByKeyIncludingExpired")
	defer span.End()

	filter := bson.M{
		"meta.authentic_source": bson.M{"$eq": authenticSource},
		"meta.scope":            bson.M{"$eq": scope},
		"meta.document_id":      bson.M{"$eq": documentID},
	}

	res := &model.CompleteDocument{}
	if err := c.Coll.FindOne(ctx, filter).Decode(res); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	return res, nil
}

// notExpiredAt is the $or branch list that admits a document whose
// administrative validity has not passed at now.
//
// A query for a null field matches documents where the field is missing as
// well as those where it is explicitly null, which is what every document
// written with the omitempty tag - and every document written before the
// field existed - needs it to do.
func notExpiredAt(now time.Time) bson.A {
	return bson.A{
		bson.M{"meta.valid_not_after": nil},
		bson.M{"meta.valid_not_after": bson.M{"$gt": now}},
	}
}

// DeleteByKey deletes a document by its natural key (authentic_source, scope, document_id)
func (c *DatastoreColl) DeleteByKey(ctx context.Context, authenticSource, scope, documentID string) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:deleteDocumentByKey")
	defer span.End()

	filter := bson.M{
		"meta.authentic_source": bson.M{"$eq": authenticSource},
		"meta.scope":            bson.M{"$eq": scope},
		"meta.document_id":      bson.M{"$eq": documentID},
	}

	result, err := c.Coll.DeleteOne(ctx, filter)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if result.DeletedCount == 0 {
		return helpers.ErrNoDocumentFound
	}

	return nil
}

// SearchDocumentsQuery is the query for searching documents
type SearchDocumentsQuery struct {
	Search          string `json:"search"`
	AuthenticSource string `json:"authentic_source"`
	Scope           string `json:"scope"`
	Limit           int64  `json:"limit"`

	// Reach bounds the result. Its zero value matches no document.
	Reach resourcereach.Reach `json:"-"`
}

// Search returns documents matching a text search or filters, with a limit
func (c *DatastoreColl) Search(ctx context.Context, query *SearchDocumentsQuery) ([]*model.CompleteDocument, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:searchDocuments")
	defer span.End()

	filter, matchable := datastoreFilter(query.AuthenticSource, query.Scope, query.Reach)
	if !matchable {
		return []*model.CompleteDocument{}, nil
	}
	if query.Search != "" {
		searchRegex := bson.M{"$regex": regexp.QuoteMeta(query.Search), "$options": "i"}
		filter["$or"] = bson.A{
			bson.M{"meta.document_id": searchRegex},
			bson.M{"meta.authentic_source": searchRegex},
			bson.M{"meta.scope": searchRegex},
			bson.M{"identity_mapping_ids": searchRegex},
			bson.M{"document_data.family_name": searchRegex},
			bson.M{"document_data.given_name": searchRegex},
			bson.M{"document_data.email": searchRegex},
			bson.M{"document_data.birthdate": searchRegex},
		}
	}

	limit := int64(50)
	if query.Limit > 0 && query.Limit <= 200 {
		limit = query.Limit
	}

	opts := options.Find().SetLimit(limit).SetSort(bson.D{{Key: "meta.created_at", Value: -1}})

	cursor, err := c.Coll.Find(ctx, filter, opts)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	var res []*model.CompleteDocument
	if err := cursor.All(ctx, &res); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	return res, nil
}

// ListAuthenticSources returns all unique authentic_source values in the datastore
func (c *DatastoreColl) ListAuthenticSources(ctx context.Context) ([]string, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:listAuthenticSources")
	defer span.End()

	var results []string
	err := c.Coll.Distinct(ctx, "meta.authentic_source", bson.D{}).Decode(&results)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	slices.Sort(results)
	return results, nil
}

// MarkIssued recomputes a document's deletion deadline now that an issuance
// has completed. It does nothing when the scope's retention has no
// on_issuance rule.
func (c *DatastoreColl) MarkIssued(ctx context.Context, meta *model.MetaData, issuance Issuance) error {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:markIssued")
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
	// written between the two operations is not given a deadline computed
	// from the content it replaced. It does not make the update exact: a
	// replacement carrying the same validity still matches, because this
	// key is all an issuance carries. Narrowing that further needs a
	// revision carried through the issuance cache, which is issue #155.
	//
	// meta.issued_at is what the deadline is held against, and the
	// deadline itself does the ordering.
	//
	// A document never issued carries the expiry-only deadline its save
	// stamped, and the first issuance may move it EARLIER, because
	// retention takes the earliest deadline any rule produces. Once it
	// has been issued the deadline only moves later: the deadline is a
	// promise made to a live authorization context, two contexts can
	// hold one document, and the later issuance's context may well end
	// sooner than the earlier one's. See the SQL store's MarkIssued,
	// which says the same at length; the two must answer alike.
	//
	// Holding an existing deadline against a new one is safe only
	// because the validity is repeated here - a document whose expiry
	// moved fails this filter rather than being kept past it.
	issuedAt := issuance.At.UTC()
	filter := bson.M{
		"meta.authentic_source": bson.M{"$eq": meta.AuthenticSource},
		"meta.scope":            bson.M{"$eq": meta.Scope},
		"meta.document_id":      bson.M{"$eq": meta.DocumentID},
		"meta.valid_not_after":  bson.M{"$eq": stored.Meta.ValidNotAfter},
		"$or": []bson.M{
			{"meta.issued_at": bson.M{"$eq": nil}},
			{"meta.delete_after": bson.M{"$eq": nil}},
			{"meta.delete_after": bson.M{"$lt": *deadline}},
		},
	}
	update := bson.M{"$set": bson.M{"meta.delete_after": *deadline, "meta.issued_at": issuedAt}}
	res, err := c.Coll.UpdateOne(ctx, filter, update)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	if res.MatchedCount == 0 {
		// Either the document changed under the issuance - its own
		// write stamped whatever its content now calls for - or it
		// already carries a deadline at least this late.
		return nil
	}
	c.log.Info("document scheduled for deletion after issuance",
		"authentic_source", meta.AuthenticSource, "scope", meta.Scope,
		"document_id", meta.DocumentID, "delete_after", deadline.Format(time.RFC3339))
	return nil
}

// SweepExpired removes documents whose deletion deadline has passed, and
// returns how many went and how many it selected. Only the selection
// says whether there is more to do; see the interface.
//
// MongoDB could expire these itself through a TTL index on
// meta.delete_after, and deliberately does not: the server deletes the
// document without the application ever learning which one went, and an
// automatic deletion has to be accountable afterwards. The index on that
// field is a plain one, and this sweep is the whole mechanism, as it is on
// SQL.
func (c *DatastoreColl) SweepExpired(ctx context.Context, now time.Time, scopes RetentionScopes) (int64, int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:sweepExpired")
	defer span.End()

	// No scope to sweep deletes nothing. The empty selection is what a
	// deployment with no retention configured produces, and reading it as
	// "unfiltered" would turn that into a sweep of everything stamped.
	if scopes.Empty() {
		return 0, 0, nil
	}

	filter := bson.M{"meta.delete_after": bson.M{"$ne": nil, "$lte": now}}
	switch {
	case scopes.All && len(scopes.Except) > 0:
		filter["meta.scope"] = bson.M{"$nin": scopes.Except}
	case !scopes.All:
		filter["meta.scope"] = bson.M{"$in": scopes.Only}
	}

	// Read the due keys first so each deletion can be named, and bound
	// the pass the way the SQL sweep does.
	opts := options.Find().
		SetProjection(bson.M{"meta.authentic_source": 1, "meta.scope": 1, "meta.document_id": 1, "meta.delete_after": 1}).
		SetSort(bson.D{bson.E{Key: "meta.delete_after", Value: 1}}).
		SetLimit(retentionSweepBatch)
	cursor, err := c.Coll.Find(ctx, filter, opts)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	var due []model.CompleteDocument
	if err := cursor.All(ctx, &due); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	selected := int64(len(due))
	if selected == 0 {
		return 0, 0, nil
	}

	var deleted int64
	for _, doc := range due {
		if doc.Meta == nil {
			continue
		}
		// The deadline is repeated in the delete, so a replacement or a
		// re-issuance that pushed it into the future between the two
		// operations keeps the document.
		one := bson.M{
			"meta.authentic_source": doc.Meta.AuthenticSource,
			"meta.scope":            doc.Meta.Scope,
			"meta.document_id":      doc.Meta.DocumentID,
			"meta.delete_after":     bson.M{"$ne": nil, "$lte": now},
		}
		res, err := c.Coll.DeleteOne(ctx, one)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return deleted, selected, err
		}
		if res.DeletedCount == 0 {
			continue
		}
		deleted += res.DeletedCount
		deleteAfter := ""
		if doc.Meta.DeleteAfter != nil {
			deleteAfter = doc.Meta.DeleteAfter.Format(time.RFC3339)
		}
		c.log.Info("retention removed a document past its deletion deadline",
			"authentic_source", doc.Meta.AuthenticSource, "scope", doc.Meta.Scope,
			"document_id", doc.Meta.DocumentID, "delete_after", deleteAfter)
	}
	return deleted, selected, nil
}

// BackfillDeadlines stamps a deletion deadline on documents that have a
// valid_not_after but no deadline yet. See DatastoreStore.
func (c *DatastoreColl) BackfillDeadlines(ctx context.Context, scopes RetentionScopes, limit int64) (int64, int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:backfillDeadlines")
	defer span.End()

	if scopes.Empty() || limit <= 0 {
		return 0, 0, nil
	}

	filter := bson.M{
		"meta.delete_after":    nil,
		"meta.valid_not_after": bson.M{"$ne": nil},
	}
	// "Every scope except these" rather than a list: a datastore holds
	// documents under scopes the configuration no longer names, and those
	// are held under the default like any other.
	switch {
	case scopes.All && len(scopes.Except) > 0:
		filter["meta.scope"] = bson.M{"$nin": scopes.Except}
	case !scopes.All:
		filter["meta.scope"] = bson.M{"$in": scopes.Only}
	}
	opts := options.Find().
		SetProjection(bson.M{"meta.authentic_source": 1, "meta.scope": 1, "meta.document_id": 1, "meta.valid_not_after": 1}).
		SetSort(bson.D{bson.E{Key: "meta.valid_not_after", Value: 1}}).
		SetLimit(limit)
	cursor, err := c.Coll.Find(ctx, filter, opts)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	var todo []model.CompleteDocument
	if err := cursor.All(ctx, &todo); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}

	selected := int64(len(todo))
	var stamped int64
	for _, doc := range todo {
		if doc.Meta == nil || doc.Meta.ValidNotAfter == nil {
			continue
		}
		deadline, err := deletionDeadline(c.Service.cfg, doc.Meta, nil)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return stamped, selected, err
		}
		if deadline == nil {
			continue
		}
		// Both the absent deadline and the validity it was computed
		// from are repeated, so a write between the two operations is
		// never overwritten with a deadline derived from what the
		// document used to hold. Without the second, a replacement
		// that dropped valid_not_after would be given the old expiry
		// and swept.
		one := bson.M{
			"meta.authentic_source": doc.Meta.AuthenticSource,
			"meta.scope":            doc.Meta.Scope,
			"meta.document_id":      doc.Meta.DocumentID,
			"meta.delete_after":     nil,
			"meta.valid_not_after":  bson.M{"$eq": doc.Meta.ValidNotAfter},
		}
		res, err := c.Coll.UpdateOne(ctx, one, bson.M{"$set": bson.M{"meta.delete_after": deadline}})
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return stamped, selected, err
		}
		stamped += res.ModifiedCount
	}
	return stamped, selected, nil
}

// ClearDeadlines withdraws the deletion deadline from documents in scopes
// whose retention is now indefinite.
//
// Bounded and worked per document rather than done as one UpdateMany, so
// a large datastore is cleared over several passes and each withdrawal is
// logged: a deadline no operator asked for being taken off a document is
// as much a change to the record as a deletion is.
func (c *DatastoreColl) ClearDeadlines(ctx context.Context, scopes RetentionScopes, limit int64) (int64, int64, error) {
	ctx, span := c.Service.tracer.Start(ctx, "db:vc:datastore:clearDeadlines")
	defer span.End()

	if scopes.Empty() || limit <= 0 {
		return 0, 0, nil
	}

	filter := bson.M{"meta.delete_after": bson.M{"$ne": nil}}
	switch {
	case scopes.All && len(scopes.Except) > 0:
		filter["meta.scope"] = bson.M{"$nin": scopes.Except}
	case !scopes.All:
		filter["meta.scope"] = bson.M{"$in": scopes.Only}
	}
	opts := options.Find().
		SetProjection(bson.M{"meta.authentic_source": 1, "meta.scope": 1, "meta.document_id": 1}).
		SetSort(bson.D{bson.E{Key: "meta.delete_after", Value: 1}}).
		SetLimit(limit)
	cursor, err := c.Coll.Find(ctx, filter, opts)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}
	var todo []model.CompleteDocument
	if err := cursor.All(ctx, &todo); err != nil {
		span.SetStatus(codes.Error, err.Error())
		return 0, 0, err
	}

	selected := int64(len(todo))
	var cleared int64
	for _, doc := range todo {
		if doc.Meta == nil {
			continue
		}
		if ctx.Err() != nil {
			return cleared, selected, ctx.Err()
		}
		// delete_after is repeated so a deadline stamped between the
		// find and this update - by a write or an issuance that read
		// the configuration before it changed - is not silently kept
		// while its document is counted as cleared.
		//
		// meta.issued_at is unset with it, for the reason the SQL
		// store's ClearDeadlines gives at length: the stamp says the
		// deadline beside it is a promise to a context, the withdrawal
		// ends that promise, and a stamp left behind disables the
		// on_issuance rule across a policy round trip.
		one := bson.M{
			"meta.authentic_source": doc.Meta.AuthenticSource,
			"meta.scope":            doc.Meta.Scope,
			"meta.document_id":      doc.Meta.DocumentID,
			"meta.delete_after":     bson.M{"$ne": nil},
		}
		res, err := c.Coll.UpdateOne(ctx, one, bson.M{"$unset": bson.M{"meta.delete_after": "", "meta.issued_at": ""}})
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return cleared, selected, err
		}
		if res.ModifiedCount > 0 {
			c.log.Info("deletion deadline withdrawn: the scope is kept indefinitely",
				"authentic_source", doc.Meta.AuthenticSource, "scope", doc.Meta.Scope,
				"document_id", doc.Meta.DocumentID)
		}
		cleared += res.ModifiedCount
	}
	return cleared, selected, nil
}
