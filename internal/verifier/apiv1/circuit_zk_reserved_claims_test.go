package apiv1

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A req handle names the claim its result is published under, and a
// verified presentation already carries circuit_id and proof_system.
//
// The results were written after the metadata, so a handle spelled like
// one of those did not sit beside it - it replaced it. An age_check
// returning under "circuit_id" published `circuit_id: true`, and a
// pseudonym under "proof_system" replaced the proof system's name with
// 32 bytes of pseudonym. Those two claims are what every consumer
// downstream reads to decide what it is looking at.
func TestAReqHandleCannotOverwriteThePresentationMetadata(t *testing.T) {
	pseudonym := make([]byte, 32)
	pseudonym[0] = 0xbb

	for name, tc := range map[string]struct {
		presentation openid4vp.ZkpPresentation
		verified     map[string][]byte
	}{
		"a pseudonym returned under the proof system's name": {
			presentation: openid4vp.ZkpPresentation{SystemID: nymauth.SystemVegaNymAuth},
			verified:     map[string][]byte{nymauth.ClaimProofSystem: pseudonym},
		},
		"a pseudonym returned under the circuit id's name": {
			presentation: openid4vp.ZkpPresentation{SystemID: nymauth.SystemVegaNymAuth},
			verified:     map[string][]byte{nymauth.ClaimCircuitID: pseudonym},
		},
		"a satisfied predicate under the circuit id's name": {
			presentation: openid4vp.ZkpPresentation{
				SystemID:  nymauth.SystemVegaNymAuth,
				Satisfied: []string{nymauth.ClaimCircuitID},
			},
			verified: map[string][]byte{},
		},
		"a pseudonym returned under the proof time's name": {
			presentation: openid4vp.ZkpPresentation{SystemID: nymauth.SystemVegaNymAuth},
			verified:     map[string][]byte{nymauth.ClaimProofTime: pseudonym},
		},
		"a satisfied predicate under the proof time's name": {
			presentation: openid4vp.ZkpPresentation{
				SystemID:  nymauth.SystemVegaNymAuth,
				Satisfied: []string{nymauth.ClaimProofTime},
			},
			verified: map[string][]byte{},
		},
		"a satisfied predicate under the proof system's name": {
			presentation: openid4vp.ZkpPresentation{
				SystemID:  nymauth.SystemVegaNymAuth,
				Satisfied: []string{nymauth.ClaimProofSystem},
			},
			verified: map[string][]byte{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := circuitZkCredential("scope", tc.presentation, tc.verified)
			require.Error(t, err, "a handle that lands on a metadata claim must be refused, not rendered")
			assert.ErrorContains(t, err, "already carries")
		})
	}

	t.Run("and every other handle is published beside the metadata", func(t *testing.T) {
		credential, err := circuitZkCredential("scope", openid4vp.ZkpPresentation{
			SystemID:  nymauth.SystemVegaNymAuth,
			Satisfied: []string{"age-1"},
		}, map[string][]byte{"nym-1": pseudonym})
		require.NoError(t, err)

		claims := credential.Credential
		assert.Equal(t, nymauth.SystemVegaNymAuth, claims[nymauth.ClaimCircuitID])
		assert.Equal(t, nymauth.ProofSystemVega, claims[nymauth.ClaimProofSystem])
		assert.Equal(t, true, claims["age-1"])
		assert.NotNil(t, claims["nym-1"])
	})
}
