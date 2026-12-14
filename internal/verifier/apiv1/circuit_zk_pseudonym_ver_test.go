package apiv1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `ver` reached nothing: not the backend selection, not the public
// inputs, not the proof bytes. A request changed from ver 1 to ver 2 was
// therefore satisfied by a perfectly ordinary version-1 proof, while the
// rulebook's own unsatisfiability vector for it
// (pkg/openid4vp/testdata/zkp_req/zkp_req_unsat/err_pseudonym_ver_2.json,
// expecting pseudonym_ver_unsupported) sat vendored beside a verifier
// that accepted it.
func TestAPseudonymVersionThisBuildDoesNotImplementIsRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	session := circuitZkSession{Transcript: []byte("transcript"), DocType: "eu.europa.ec.eudi.nym_auth.1"}

	request := func(params map[string]any) error {
		_, err := circuitZkVerifierRequest(session, &key.PublicKey,
			[]openid4vp.ReqItem{{FnID: openid4vp.FunctionPseudonym, Return: "nym", Params: params}})
		return err
	}

	t.Run("the version the circuits implement", func(t *testing.T) {
		assert.NoError(t, request(map[string]any{"ver": 1}))
		assert.NoError(t, request(map[string]any{"ver": float64(1)}), "a JSON number decodes as a float64")
		assert.NoError(t, request(map[string]any{"ver": json.Number("1")}))
	})

	t.Run("any other version", func(t *testing.T) {
		for name, params := range map[string]map[string]any{
			"two":        {"ver": 2},
			"two, JSON":  {"ver": float64(2)},
			"zero":       {"ver": 0},
			"negative":   {"ver": -1},
			"fractional": {"ver": 1.5},
			"a string":   {"ver": "1"},
		} {
			err := request(params)
			require.Errorf(t, err, "%s was accepted", name)
			assert.Contains(t, err.Error(), "ver", name)
		}
	})

	t.Run("an absent ver is the profile check's business", func(t *testing.T) {
		// Refusing it here would refuse every preset the profile check
		// accepts on `config` alone, which is a documented gap in that
		// check rather than a statement being verified wrongly.
		assert.NoError(t, request(nil))
		assert.NoError(t, request(map[string]any{"config": "known-offender-matching-ssc"}))
	})
}
