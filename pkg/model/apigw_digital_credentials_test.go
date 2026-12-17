package model

import (
	"testing"

	"github.com/creasty/defaults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

// TestAPIGWDigitalCredentialsDefaultsOn: issuance over the DC API shipped
// before this switch existed, gated only by whether the browser could
// fulfil it. A deployment that upgrades without touching its config keeps
// the button.
func TestAPIGWDigitalCredentialsDefaultsOn(t *testing.T) {
	var cfg APIGWDigitalCredentials
	require.NoError(t, defaults.Set(&cfg))

	assert.True(t, BoolVal(cfg.Enable, true))
}

// TestAPIGWDigitalCredentialsUnsetIsOn covers the config that never names
// the section at all, which is every config written before it existed.
func TestAPIGWDigitalCredentialsUnsetIsOn(t *testing.T) {
	var apigw APIGW
	require.NoError(t, yaml.Unmarshal([]byte("public_url: https://issuer.example\n"), &apigw))

	assert.True(t, BoolVal(apigw.DigitalCredentials.Enable, true),
		"a config that predates the switch must not lose the feature")
}

// TestAPIGWDigitalCredentialsCanBeTurnedOff is the point of the change:
// an operator who writes enable: false gets false, not the default.
func TestAPIGWDigitalCredentialsCanBeTurnedOff(t *testing.T) {
	var apigw APIGW
	require.NoError(t, yaml.Unmarshal([]byte("digital_credentials:\n  enable: false\n"), &apigw))

	require.NotNil(t, apigw.DigitalCredentials.Enable,
		"an explicit false must be distinguishable from unset")
	assert.False(t, BoolVal(apigw.DigitalCredentials.Enable, true))
}

// TestAPIGWDigitalCredentialsExplicitTrue: the other half, so the test
// above is not merely asserting that the pointer is nil-ish.
func TestAPIGWDigitalCredentialsExplicitTrue(t *testing.T) {
	var apigw APIGW
	require.NoError(t, yaml.Unmarshal([]byte("digital_credentials:\n  enable: true\n"), &apigw))

	require.NotNil(t, apigw.DigitalCredentials.Enable)
	assert.True(t, BoolVal(apigw.DigitalCredentials.Enable, false))
}
