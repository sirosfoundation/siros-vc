package model

import (
	"testing"

	"github.com/creasty/defaults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEphemeralKeyCurveDefaultIsP256 pins the struct-tag default.
//
// The curve is advertised to the wallet rather than negotiated with it, so
// raising this default silently would strand every wallet that does
// ECDH-ES over P-256 only. Changing it has to be a deliberate edit that
// breaks this test.
func TestEphemeralKeyCurveDefaultIsP256(t *testing.T) {
	cfg := ResponseEncryption{}
	require.NoError(t, defaults.Set(&cfg))

	assert.Equal(t, "P-256", cfg.EphemeralKeyCurve)
}

// TestEphemeralEncryptionKeyCurveIsNilSafe covers the paths the two
// services reach it by. A deployment with no common section at all must
// give the empty string, which openid4vp.EphemeralKeyCurve reads as the
// default - not a panic, and not a curve nobody chose.
func TestEphemeralEncryptionKeyCurveIsNilSafe(t *testing.T) {
	var nilCfg *Cfg
	assert.Equal(t, "", nilCfg.EphemeralEncryptionKeyCurve())

	assert.Equal(t, "", (&Cfg{}).EphemeralEncryptionKeyCurve())

	configured := &Cfg{Common: &Common{
		ResponseEncryption: ResponseEncryption{EphemeralKeyCurve: "P-384"},
	}}
	assert.Equal(t, "P-384", configured.EphemeralEncryptionKeyCurve())
}
