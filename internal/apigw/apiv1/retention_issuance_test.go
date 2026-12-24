package apiv1

import (
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/apigw/cache"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRetentionTestClient(t *testing.T, retention string) (*Client, *memoryDatastoreStore) {
	t.Helper()
	log, err := logger.New("test", "", false)
	require.NoError(t, err)

	datastore := newMemoryDatastoreStore()
	if retention != "" {
		parsed, err := model.ParseRetention(retention)
		require.NoError(t, err)
		datastore.retention = parsed
	}
	return &Client{log: log, datastoreStore: datastore}, datastore
}

// The on_issuance anchor is "a credential was issued from this document",
// and the issuance handler is the only place that knows it happened.
func TestIssuingACredentialStartsTheClockOnItsSourceDocument(t *testing.T) {
	client, datastore := newRetentionTestClient(t, "on_issuance+7D")
	seedDoc(t, datastore, "SUNET", "pid", "doc-1", []string{"person-1"}, map[string]any{"n": "1"})

	doc, err := datastore.GetByKey(t.Context(), "SUNET", "pid", "doc-1")
	require.NoError(t, err)
	require.Nil(t, doc.Meta.DeleteAfter, "an uncollected document carries no deadline")

	client.markSourceDocumentIssued(t.Context(), doc, nil)

	stored, err := datastore.GetByKey(t.Context(), "SUNET", "pid", "doc-1")
	require.NoError(t, err)
	require.NotNil(t, stored.Meta.DeleteAfter, "the issuance must have scheduled the deletion")
	assert.WithinDuration(t, time.Now().UTC().AddDate(0, 0, 7), *stored.Meta.DeleteAfter, time.Minute)
	assert.Equal(t, []string{docKey("SUNET", "pid", "doc-1")}, datastore.issued)
}

// A credential assembled from an assertion or an external API has no row in
// the datastore, so there is nothing to schedule and nothing to report.
func TestACredentialWithNoSourceDocumentSchedulesNothing(t *testing.T) {
	tts := []struct {
		name string
		doc  *model.CompleteDocument
	}{
		{"no document at all", nil},
		{"no meta", &model.CompleteDocument{}},
		{"no document id", &model.CompleteDocument{Meta: &model.MetaData{AuthenticSource: "SUNET", Scope: "pid"}}},
		{"no authentic source", &model.CompleteDocument{Meta: &model.MetaData{Scope: "pid", DocumentID: "doc-1"}}},
		{"no scope", &model.CompleteDocument{Meta: &model.MetaData{AuthenticSource: "SUNET", DocumentID: "doc-1"}}},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			client, datastore := newRetentionTestClient(t, "on_issuance")
			client.markSourceDocumentIssued(t.Context(), tt.doc, nil)
			assert.Empty(t, datastore.issued)
		})
	}
}

// The credential has already been produced by the time this runs, so a
// failure to write the deadline must not turn into a refused issuance.
func TestAFailureToScheduleDoesNotFailTheIssuance(t *testing.T) {
	client, _ := newRetentionTestClient(t, "on_issuance")

	// Never stored, so MarkIssued cannot find it.
	absent := &model.CompleteDocument{Meta: &model.MetaData{
		AuthenticSource: "SUNET", Scope: "pid", DocumentID: "never-stored",
	}}

	assert.NotPanics(t, func() {
		client.markSourceDocumentIssued(t.Context(), absent, nil)
	})
}

// issuanceHorizon decides how long an on_issuance deadline is held off.
// Issue #152 anchors that rule to the authorization context rather than to
// the first credential response: the same context serves the rest of a
// batch and the refresh-token path.
func TestTheIssuanceHorizonIsTheFurthestTokenTheContextHolds(t *testing.T) {
	created := time.Now().UTC()
	access := created.Add(5 * time.Minute)
	refresh := created.Add(10 * time.Minute)

	tests := []struct {
		name    string
		context *cache.AuthorizationContext
		want    time.Time
	}{
		{
			name:    "no context at all is no floor",
			context: nil,
		},
		{
			name:    "a context with no token deadline is no floor",
			context: &cache.AuthorizationContext{CreatedAt: created},
		},
		// The shape OAuthToken actually builds: the context's own
		// deadline and the access token's on Token, and neither of
		// the two fields this first read. It returned a zero horizon,
		// so a bare on_issuance deleted the source document while the
		// access token that fetches the rest of the batch was valid.
		{
			name: "the context the issuer's token endpoint builds",
			context: &cache.AuthorizationContext{
				CreatedAt: created,
				ExpiresAt: access.Unix(),
				Token:     &cache.Token{AccessToken: "a", ExpiresAt: access.Unix()},
			},
			want: access,
		},
		{
			name: "the context's own deadline when it is the only one",
			context: &cache.AuthorizationContext{
				CreatedAt: created,
				ExpiresAt: access.Unix(),
			},
			want: access,
		},
		{
			name: "the token's deadline when it reaches past the context's",
			context: &cache.AuthorizationContext{
				CreatedAt: created,
				ExpiresAt: access.Unix(),
				Token:     &cache.Token{AccessToken: "a", ExpiresAt: refresh.Unix()},
			},
			want: refresh,
		},
		{
			name: "the access token when it is the only one",
			context: &cache.AuthorizationContext{
				CreatedAt:            created,
				AccessTokenExpiresAt: access.Unix(),
			},
			want: access,
		},
		{
			name: "the refresh token when it reaches further",
			context: &cache.AuthorizationContext{
				CreatedAt:             created,
				AccessTokenExpiresAt:  access.Unix(),
				RefreshTokenExpiresAt: refresh.Unix(),
			},
			want: refresh,
		},
		{
			name: "never past the context's own physical life",
			context: &cache.AuthorizationContext{
				CreatedAt:             created,
				RefreshTokenExpiresAt: created.Add(24 * time.Hour).Unix(),
			},
			// The cache expires the context on created_at, so a token
			// deadline past that names a context already gone.
			want: created.Add(cache.AuthContextTTL),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := issuanceHorizon(tt.context)
			if tt.want.IsZero() {
				assert.True(t, got.IsZero(), "no floor, so the rule's own deadline stands")
				return
			}
			assert.WithinDuration(t, tt.want, got, time.Second)
		})
	}
}
