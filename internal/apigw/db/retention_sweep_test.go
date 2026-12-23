package db

import (
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
)

// The sweep has to run at least as often as the shortest deadline anyone
// configured, or a rule written in minutes waits out the default hour.
func TestTheSweepIntervalFollowsTheShortestConfiguredRule(t *testing.T) {
	tts := []struct {
		name      string
		retention string
		scopes    map[string]model.DatastoreScope
		want      time.Duration
	}{
		{
			name:      "nothing configured",
			retention: "",
			want:      defaultRetentionSweepInterval,
		},
		{
			name:      "indefinite",
			retention: "indefinite",
			want:      defaultRetentionSweepInterval,
		},
		{
			name:      "an offset longer than the default does not slow it down",
			retention: "on_expiry+30D",
			want:      defaultRetentionSweepInterval,
		},
		{
			name:      "an offset shorter than the default speeds it up",
			retention: "on_expiry+5m",
			want:      5 * time.Minute,
		},
		{
			name:      "a scope's own rule counts too",
			retention: "on_expiry+30D",
			scopes:    map[string]model.DatastoreScope{"pid": {Retention: "on_issuance+2m"}},
			want:      2 * time.Minute,
		},
		{
			name:      "the floor stops a one-minute rule becoming a busy loop",
			retention: "on_expiry+1m",
			want:      time.Minute,
		},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			s := &Service{cfg: &model.Cfg{APIGW: &model.APIGW{DataSources: model.DataSources{
				Datastore: model.DatastoreConfig{Retention: tt.retention, Scopes: tt.scopes},
			}}}}
			assert.InDelta(t, tt.want.Seconds(), s.retentionSweepInterval().Seconds(), 1)
		})
	}
}

// The issuer and registry share this package's Service and have no APIGW
// configuration at all.
func TestTheSweepIntervalSurvivesAConfigWithNoAPIGW(t *testing.T) {
	assert.Equal(t, defaultRetentionSweepInterval, (&Service{}).retentionSweepInterval())
	assert.Equal(t, defaultRetentionSweepInterval, (&Service{cfg: &model.Cfg{}}).retentionSweepInterval())
}
