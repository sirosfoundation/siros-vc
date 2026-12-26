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

// The floor issue #152 asks for: an on_issuance deadline never falls
// inside the life of the authorization context that produced the
// issuance, because that context still serves the rest of a batch and the
// refresh-token path.
func TestAnIssuanceDeadlineIsFlooredAtTheContextHorizon(t *testing.T) {
	meta := &model.MetaData{Scope: "pid"}
	at := time.Now().UTC()
	horizon := at.Add(15 * time.Minute)

	deadline, err := deletionDeadline(retentionCfg("on_issuance"), meta, &Issuance{At: at, Horizon: horizon})
	require.NoError(t, err)
	require.NotNil(t, deadline)
	assert.WithinDuration(t, horizon, *deadline, time.Second,
		"a bare on_issuance would otherwise be due the moment the first credential is returned")
}

func TestAnIssuanceDeadlinePastTheHorizonIsLeftAlone(t *testing.T) {
	meta := &model.MetaData{Scope: "pid"}
	at := time.Now().UTC()

	deadline, err := deletionDeadline(retentionCfg("on_issuance+7D"), meta,
		&Issuance{At: at, Horizon: at.Add(15 * time.Minute)})
	require.NoError(t, err)
	require.NotNil(t, deadline)
	assert.WithinDuration(t, at.AddDate(0, 0, 7), *deadline, time.Second,
		"the horizon is a floor, not a replacement")
}

// An expiry rule still falls first. A document past its valid_not_after is
// refused for issuance anyway, so there is nothing left for the context to
// produce from it.
func TestTheExpiryRuleStillFallsAheadOfTheHorizon(t *testing.T) {
	soon := time.Now().UTC().Add(time.Minute)
	meta := &model.MetaData{Scope: "pid", ValidNotAfter: &soon}
	at := time.Now().UTC()

	deadline, err := deletionDeadline(retentionCfg("on_issuance, on_expiry"), meta,
		&Issuance{At: at, Horizon: at.Add(15 * time.Minute)})
	require.NoError(t, err)
	require.NotNil(t, deadline)
	assert.WithinDuration(t, soon, *deadline, time.Second)
}

func TestAZeroHorizonIsNoFloor(t *testing.T) {
	meta := &model.MetaData{Scope: "pid"}
	at := time.Now().UTC()

	deadline, err := deletionDeadline(retentionCfg("on_issuance"), meta, &Issuance{At: at})
	require.NoError(t, err)
	require.NotNil(t, deadline)
	assert.WithinDuration(t, at, *deadline, time.Second)
}
