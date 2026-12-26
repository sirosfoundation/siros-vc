package configuration

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func retentionTestCfg(def string, scopes map[string]model.DatastoreScope) *model.Cfg {
	return &model.Cfg{APIGW: &model.APIGW{DataSources: model.DataSources{
		Datastore: model.DatastoreConfig{Retention: def, Scopes: scopes},
	}}}
}

// A retention nobody can read is a deployment that would delete on rules it
// guessed at, so startup refuses rather than falls back.
func TestAnUnreadableRetentionRefusesStartup(t *testing.T) {
	log := logger.NewSimple("test")

	tts := []struct {
		name   string
		cfg    *model.Cfg
		wantIn string
	}{
		{
			name:   "the datastore default",
			cfg:    retentionTestCfg("on_expiry+7q", nil),
			wantIn: "apigw.data_sources.datastore.retention",
		},
		{
			name:   "a scope's override",
			cfg:    retentionTestCfg("on_expiry", map[string]model.DatastoreScope{"pid": {Retention: "whenever"}}),
			wantIn: "apigw.data_sources.datastore.scopes.pid.retention",
		},
		{
			name:   "the wrong case on a unit",
			cfg:    retentionTestCfg("on_expiry+7d", nil),
			wantIn: `"D" is days`,
		},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			err := checkDatastoreRetention(tt.cfg, "apigw", log)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantIn)
		})
	}
}

func TestAReadableRetentionPassesStartup(t *testing.T) {
	log := logger.NewSimple("test")

	cfg := retentionTestCfg("on_expiry", map[string]model.DatastoreScope{
		"pid":  {Retention: "on_issuance+7D, on_expiry+30D"},
		"ehic": {},
	})
	require.NoError(t, checkDatastoreRetention(cfg, "apigw", log))
}

// Only the apigw holds a datastore; the other services share the config
// type and must not be refused by a check that does not apply to them.
func TestTheRetentionCheckOnlyAppliesToTheAPIGW(t *testing.T) {
	log := logger.NewSimple("test")

	require.NoError(t, checkDatastoreRetention(retentionTestCfg("nonsense", nil), "verifier", log))
	require.NoError(t, checkDatastoreRetention(&model.Cfg{}, "apigw", log))
}
