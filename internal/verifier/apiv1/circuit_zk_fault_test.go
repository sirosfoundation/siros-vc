package apiv1

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/siros-vc/pkg/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
)

// A verifier fault must carry its status EXPLICITLY, because the layer
// above infers one from the error's text when it does not.
//
// pkg/httphelpers/status.go reads words: "authentication" answers 401,
// "malformed" and "invalid" answer 400, "token" answers 401. Each of
// those is a word a trust service, a key resolver or a database puts in
// its own failures - so this verifier's outage reached the wallet as the
// wallet's own mistake, with a status that sends its author to look at
// the one place the fault is not. The default is 500 and is right; the
// words that override it are not, and a fault is not the place to find
// out which of them an error chain happens to contain.
//
// The cases below are phrasings this path can actually produce. Each is
// a failure of something BEHIND the verifier, and each would have been
// blamed on the caller.
func TestAVerifierFaultIsAnExplicit500WhateverItsTextSays(t *testing.T) {
	for name, tc := range map[string]struct {
		cause      error
		wouldBlame int
	}{
		"a trust service that would not authenticate": {
			errors.New("trust evaluation: authentication to the policy decision point failed"), http.StatusUnauthorized,
		},
		"a dependency that answered with nonsense": {
			errors.New("trust evaluation: malformed response from the policy decision point"), http.StatusBadRequest,
		},
		"a service token this verifier could not mint": {
			errors.New("could not obtain a token for the trust service"), http.StatusUnauthorized,
		},
		"an invalid circuit artifact of our own": {
			errors.New("the configured circuit artifact is invalid"), http.StatusBadRequest,
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The status the text alone would have produced: this is
			// what made the fix necessary, and pinning it here means
			// the test cannot quietly stop being about anything.
			require.NotEqual(t, http.StatusInternalServerError, tc.wouldBlame,
				"this case is only interesting if the text would mis-classify it")

			err := refusalClient(t, nil).zkpReqError("pid", "zkp_req verification failed", tc.cause)
			require.Error(t, err)

			_, isRefusal := zkpReqRefusalFrom(err)
			assert.False(t, isRefusal, "a fault behind the verifier is not a refusal of the wallet's presentation")

			var shaped *helpers.Error
			require.ErrorAs(t, err, &shaped, "a fault must reach the HTTP layer with a status of its own")
			assert.Equal(t, http.StatusInternalServerError, shaped.HTTPStatus)
			assert.Equal(t, CodeZkpReqVerifierFault, shaped.Title)

			// And it says nothing about what failed. The cause has been
			// logged; the caller can do nothing with this verifier's
			// internals and should not be shown them.
			assert.NotContains(t, err.Error(), "policy decision point")
			assert.NotContains(t, err.Error(), "circuit artifact")
		})
	}
}

// A refusal's CAUSE has to reach the log, because the detail that
// reaches the wallet does not carry it.
//
// zkp_req_proof_did_not_verify covers two different things - a proof
// the library read and rejected, and one the binding refused on its own
// guards before any circuit saw it - and the detail names only the
// handle. Without the cause in the log line, an operator reading the
// WARN cannot tell whether a cryptographic check ran at all, which is
// exactly what the operator documentation promises they can.
//
// zkpReqRefusal has carried the cause since it was written, for "a log
// line and a test" per its own comment. Nothing printed it.
func TestARefusalLogsTheCauseTheWalletIsNotTold(t *testing.T) {
	dir := t.TempDir()
	log, err := logger.New("czk", dir, false)
	require.NoError(t, err)
	client := &Client{log: log, cfg: &model.Cfg{Verifier: &model.Verifier{}}}

	// The binding refusal the documentation singles out: a proof past
	// the ABI's cap, which never reached a circuit.
	cause := errors.New("nymauth/vega: the proof cannot be read: it is 524290 bytes, and this ABI takes at most 524289")
	err = client.zkpReqError("pid", "zkp_req proof did not verify",
		refuseZkpReq(CodeZkpReqProofDidNotVerify, `the proof did not verify for handle "nym"`, cause))

	var shaped *helpers.Error
	require.ErrorAs(t, err, &shaped)
	assert.NotContains(t, shaped.Err, "524290", "the wallet is told the handle, not this verifier's internals")

	written, readErr := os.ReadFile(filepath.Join(dir, "czk.log"))
	require.NoError(t, readErr)
	line := string(written)

	assert.Contains(t, line, CodeZkpReqProofDidNotVerify)
	assert.Contains(t, line, "524290",
		"an operator cannot tell a binding refusal from a verification failure without the cause")
	assert.Contains(t, line, "the proof cannot be read")
}

// The other half of the same line: a real refusal inside the chain is
// still found and still renders as the wallet's 4xx. zkpReqError is the
// one door both go through, and a fix that sent everything to 500 would
// have hidden every refusal behind a req_id.
func TestAFaultCheckDoesNotSwallowARefusal(t *testing.T) {
	cause := refuseZkpReq(CodeZkpReqWrongChannel, "the presentation was delivered over the wrong channel", nil)
	err := refusalClient(t, nil).zkpReqError("pid", "zkp_req presentation refused", cause)

	var shaped *helpers.Error
	require.ErrorAs(t, err, &shaped)
	assert.Equal(t, http.StatusBadRequest, shaped.HTTPStatus)
	assert.Equal(t, CodeZkpReqWrongChannel, shaped.Title)
}
