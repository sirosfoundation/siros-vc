package db

import (
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scopeRetentionCfg is a configuration whose named scope overrides the
// datastore default.
func scopeRetentionCfg(scope, retention string) *model.Cfg {
	return &model.Cfg{APIGW: &model.APIGW{DataSources: model.DataSources{
		Datastore: model.DatastoreConfig{
			Retention: "on_expiry",
			Scopes:    map[string]model.DatastoreScope{scope: {Retention: retention}},
		},
	}}}
}

// A retention expression that cannot be read is an error, not a document
// kept for ever by accident: the caller decides what to do, and every
// caller here refuses the write.
func TestADeadlineFromAnUnreadableRetentionIsAnError(t *testing.T) {
	validNotAfter := time.Now().UTC()
	meta := &model.MetaData{Scope: "pid", ValidNotAfter: &validNotAfter}

	_, err := deletionDeadline(scopeRetentionCfg("pid", "on_expiry+1X"), meta, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pid")
}

func TestStampingADeadlineCarriesTheSameRefusal(t *testing.T) {
	validNotAfter := time.Now().UTC()
	doc := &model.CompleteDocument{Meta: &model.MetaData{Scope: "pid", ValidNotAfter: &validNotAfter}}

	require.Error(t, stampDeletionDeadline(scopeRetentionCfg("pid", "on_expiry+1X"), doc))
	assert.Nil(t, doc.Meta.DeleteAfter, "a refused write stamps nothing")
}

// Nothing to stamp is not a failure. A document arrives without metadata on
// paths that never reach retention at all.
func TestStampingADeadlineOnNothingIsNotAnError(t *testing.T) {
	assert.NoError(t, stampDeletionDeadline(retentionCfg("on_expiry"), nil))
	assert.NoError(t, stampDeletionDeadline(retentionCfg("on_expiry"), &model.CompleteDocument{}))
}

// The issuer and registry share this package's Service and configure no
// datastore, so there is no retention to apply and nothing is scheduled.
func TestNoAPIGWConfigurationSchedulesNothing(t *testing.T) {
	validNotAfter := time.Now().UTC()
	meta := &model.MetaData{Scope: "pid", ValidNotAfter: &validNotAfter}

	for _, cfg := range []*model.Cfg{nil, {}} {
		deadline, err := deletionDeadline(cfg, meta, nil)
		require.NoError(t, err)
		assert.Nil(t, deadline)
	}

	deadline, err := deletionDeadline(retentionCfg("on_expiry"), nil, nil)
	require.NoError(t, err)
	assert.Nil(t, deadline)
}
