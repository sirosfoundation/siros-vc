package apiv1

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// circuit_id and proof_system are different facts and must not be the
// same string.
//
// A system_id names the catalog entry the proof was made for; a proof
// system names the library that checks it, and the catalog gives them
// different names - urn:circuits:vega:nym_auth:v1 against vega-v1. Both
// claims were published from the system id, so every consumer was told
// the proof system was the circuit, which is the one thing this claim
// exists to say otherwise.
func TestAVerifiedPresentationPublishesItsRealProofSystem(t *testing.T) {
	for name, tc := range map[string]struct {
		systemID        string
		wantProofSystem string
	}{
		"longfellow": {nymauth.SystemLongfellowNymAuth, nymauth.ProofSystemLongfellow},
		"vega":       {nymauth.SystemVegaNymAuth, nymauth.ProofSystemVega},
	} {
		t.Run(name, func(t *testing.T) {
			credential, err := circuitZkCredential("scope", openid4vp.ZkpPresentation{
				SystemID: tc.systemID,
			}, map[string][]byte{})
			require.NoError(t, err)

			claims := credential.Credential
			assert.Equal(t, tc.systemID, claims["circuit_id"])
			assert.Equal(t, tc.wantProofSystem, claims["proof_system"],
				"proof_system must be the proof system, not the circuit id")
			assert.NotEqual(t, claims["circuit_id"], claims["proof_system"])
		})
	}

	t.Run("a system id this build cannot map publishes no proof system", func(t *testing.T) {
		// Omitted rather than guessed: a wrong proof system is worse
		// than a missing one, and the circuit id is published either
		// way, so nothing is lost.
		credential, err := circuitZkCredential("scope", openid4vp.ZkpPresentation{
			SystemID: "urn:circuits:something:else:v1",
		}, map[string][]byte{})
		require.NoError(t, err)

		claims := credential.Credential
		assert.Equal(t, "urn:circuits:something:else:v1", claims["circuit_id"])
		_, published := claims["proof_system"]
		assert.False(t, published)
	})
}

// The mapping itself: every system id this build knows maps to a proof
// system, and the two sets stay in step.
func TestEverySystemIDMapsToAProofSystem(t *testing.T) {
	systems := nymauth.Systems()
	require.Len(t, nymauth.ProofSystems(), len(systems))

	for i, systemID := range systems {
		proofSystem, known := nymauth.ProofSystem(systemID)
		require.True(t, known, "Systems() names %q but ProofSystem does not know it", systemID)
		assert.Equal(t, nymauth.ProofSystems()[i], proofSystem)
		assert.NotEqual(t, systemID, proofSystem, "a proof system is not a system id")
	}

	_, known := nymauth.ProofSystem("urn:circuits:unknown:v1")
	assert.False(t, known)
	_, known = nymauth.ProofSystem("")
	assert.False(t, known)
}
