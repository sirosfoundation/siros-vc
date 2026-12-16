package apiv1

import (
	"context"
	"crypto/ecdh"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// TestNewRefusesAnUnusableEphemeralCurve is the point of resolving the
// curve in New rather than at each key generation: a gateway configured
// with a curve it cannot generate on must not start.
//
// The heavy dependencies are nil on purpose. The curve is resolved before
// New touches any of them, so reaching one would itself be the failure
// this pins - a configuration error that got as far as the metrics.
func TestNewRefusesAnUnusableEphemeralCurve(t *testing.T) {
	cfg := &model.Cfg{Common: &model.Common{
		ResponseEncryption: model.ResponseEncryption{EphemeralKeyCurve: "secp384r1"},
	}}

	client, err := New(context.Background(), nil, nil, nil, nil, nil, nil, cfg, nil)

	require.Error(t, err)
	assert.Nil(t, client)
	assert.Contains(t, err.Error(), "secp384r1")
	assert.Contains(t, err.Error(), "is not supported")
}

// TestEphemeralCurveDefaultsWhenUnset covers the nil case, which is what a
// Client built directly in a test has. It must be the documented default
// rather than nil, which would panic at GenerateKey.
func TestEphemeralCurveDefaultsWhenUnset(t *testing.T) {
	c := &Client{}
	assert.Equal(t, ecdh.P256(), c.ephemeralCurve())
}

// TestEphemeralCurveUsesTheResolvedCurve checks the field is actually read,
// not merely stored.
func TestEphemeralCurveUsesTheResolvedCurve(t *testing.T) {
	for _, name := range openid4vp.SupportedEphemeralKeyCurves {
		t.Run(name, func(t *testing.T) {
			curve, err := openid4vp.EphemeralKeyCurve(name)
			require.NoError(t, err)

			c := &Client{ephemeralKeyCurve: curve}
			assert.Equal(t, curve, c.ephemeralCurve())
		})
	}
}
