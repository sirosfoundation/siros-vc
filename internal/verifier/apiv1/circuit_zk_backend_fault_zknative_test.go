//go:build zknative

package apiv1

import (
	"errors"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/circuits"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// stubBackend stands in for a loaded circuit handle, so a test can
// decide what Verify answers.
//
// The cache in circuitZkVerifier is the seam: a handle already in it is
// returned without loading anything, which is the only way to reach the
// branch below without a real artifact and a real proof.
type stubBackend struct{ err error }

func (s stubBackend) Verify(req verifier.Request, claimed [32]byte, proof []byte) ([32]byte, error) {
	return [32]byte{}, s.err
}

func (s stubBackend) Close() error { return nil }

func faultTestClient(t *testing.T, systemID, config string, backend verifier.Backend) *Client {
	t.Helper()
	return &Client{
		cfg: &model.Cfg{Verifier: &model.Verifier{}},
		nymAuthVerifiers: map[nymAuthVerifierKey]loadedNymAuthCircuit{
			{systemID: systemID, config: config, issuerAlg: nymauth.AlgES256}: {
				backend: backend,
				// The P-256 build, which is what the fixture's
				// issuer key is on. Stated rather than left zero,
				// so the request this client checks is the one a
				// loaded allowlist would have produced.
				entry: circuits.Entry{
					SystemID:  systemID,
					Config:    config,
					IssuerAlg: nymauth.AlgES256,
					DeviceAlg: nymauth.AlgES256,
				},
			},
		},
	}
}

// A backend that could not run is not a proof that did not verify.
//
// zknative_vega documents ZK_NYM_INTERNAL as "the library panicked", and
// the Longfellow ABI has -2, -3 and -100 for a circuit that will not
// load, a circuit it does not implement, and a panic caught at the FFI
// boundary. Every one of them is an artifact or an argument THIS process
// supplied, and in none of them did anything look at the proof.
//
// They all arrived at the caller as the same non-nil error from
// Backend.Verify, and the branch there turned every non-nil error into
// zkp_req_proof_did_not_verify: a 400 at WARN, telling a wallet author
// their proof was rejected by a library that had crashed before reading
// it - and filing this verifier's own outage at the level kept for
// someone else's mistake.
func TestABackendFaultIsNotAProofRefusal(t *testing.T) {
	const systemID = "urn:circuits:vega:nym_auth:v1"
	const config = "nym_auth_1"

	session, issuerKey := zknativeTestSession(t)
	// Request.Check refuses a zero verifier_input - a pseudonym that is
	// not scoped to this verifier - and it runs before a backend is
	// reached. Without this the test would pass on that refusal and
	// never call Verify at all.
	verifierInput, err := verifier.VerifierInput("x509_san_dns:verifier.example")
	require.NoError(t, err)
	session.VerifierInput = verifierInput

	items := []openid4vp.ReqItem{{
		FnID:   openid4vp.FunctionPseudonym,
		Return: "nym",
		Params: map[string]any{"prf": openid4vp.PrfSHA256, "config": config},
	}}
	presentation := openid4vp.ZkpPresentation{
		SystemID:   systemID,
		Proof:      []byte("not a proof"),
		Pseudonyms: map[string][]byte{"nym": make([]byte, 32)},
	}

	t.Run("a fault stays unclassified", func(t *testing.T) {
		panicked := verifier.ErrBackendFault
		client := faultTestClient(t, systemID, config,
			stubBackend{err: errors.Join(panicked, errors.New("nymauth/vega: verifying the proof: the library panicked (status 8)"))})

		verified, err := client.verifyCircuitZkPresentation(t.Context(), presentation, session, items, issuerKey)
		require.Error(t, err)
		assert.Nil(t, verified)

		_, isRefusal := zkpReqRefusalFrom(err)
		assert.False(t, isRefusal,
			"a library that panicked before reading the proof has not refused it; this reaches a wallet as 400 zkp_req_proof_did_not_verify")
		assert.ErrorIs(t, err, verifier.ErrBackendFault)
		assert.Contains(t, err.Error(), "could not check", "the operator's log line must say what actually happened")
	})

	// The other half of the line: a proof the backend really did read
	// and reject is still the wallet's, and must keep its code.
	t.Run("a rejected proof is still a refusal", func(t *testing.T) {
		client := faultTestClient(t, systemID, config,
			stubBackend{err: errors.New("zknative: nymauth_verify: the statement is not satisfied (status=-5): ")})

		_, err := client.verifyCircuitZkPresentation(t.Context(), presentation, session, items, issuerKey)
		require.Error(t, err)

		refusal, isRefusal := zkpReqRefusalFrom(err)
		require.True(t, isRefusal, "a proof the backend read and rejected is the wallet's to hear about")
		assert.Equal(t, CodeZkpReqProofDidNotVerify, refusal.Code)
	})
}
