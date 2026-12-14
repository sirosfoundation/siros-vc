package apiv1

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The response_uri is part of the mdoc SessionTranscript a zkp_req proof
// is bound to, so verification has to read back the one the request object
// was ISSUED with. Recomputed from the configuration, a changed public_url
// - or a replica configured with a different one - produces a URI the
// wallet never saw, and a genuinely valid proof is refused with
// InvalidSumcheckProof.
func TestTheZkResponseURIComesFromTheSession(t *testing.T) {
	client := &Client{cfg: &model.Cfg{Verifier: &model.Verifier{PublicURL: "https://verifier.example"}}}

	t.Run("a session that pinned one keeps it", func(t *testing.T) {
		authCtx := &cache.AuthorizationContext{ZkResponseURI: "https://as-issued.example/verification/direct_post"}

		got, err := client.zkResponseURI(authCtx, "pid")
		require.NoError(t, err)
		assert.Equal(t, "https://as-issued.example/verification/direct_post", got)

		// And the configuration moving under it changes nothing.
		client.cfg.Verifier.PublicURL = "https://moved.example"
		got, err = client.zkResponseURI(authCtx, "pid")
		require.NoError(t, err)
		assert.Equal(t, "https://as-issued.example/verification/direct_post", got,
			"a proof is bound to the URI the wallet saw, not to the one configured now")
	})

	t.Run("a session opened before the field falls back to the configuration", func(t *testing.T) {
		client.cfg.Verifier.PublicURL = "https://verifier.example"

		got, err := client.zkResponseURI(&cache.AuthorizationContext{}, "pid")
		require.NoError(t, err)
		assert.Equal(t, "https://verifier.example/verification/direct_post", got)

		// And so does no session at all.
		got, err = client.zkResponseURI(nil, "pid")
		require.NoError(t, err)
		assert.Equal(t, "https://verifier.example/verification/direct_post", got)
	})
}

// The DC API channel's other half, for the same reason: expected_origins
// is in the transcript a wallet proves over, so verification has to read
// back the origin the request object was issued with rather than
// recompute it from a configuration that may have moved.
func TestTheDCAPIOriginComesFromTheSession(t *testing.T) {
	client := &Client{cfg: &model.Cfg{Verifier: &model.Verifier{PublicURL: "https://verifier.example"}}}

	authCtx := &cache.AuthorizationContext{ZkDCAPIOrigin: "https://as-issued.example"}
	got, err := client.dcAPIOriginFor(authCtx)
	require.NoError(t, err)
	assert.Equal(t, "https://as-issued.example", got)

	client.cfg.Verifier.PublicURL = "https://moved.example"
	got, err = client.dcAPIOriginFor(authCtx)
	require.NoError(t, err)
	assert.Equal(t, "https://as-issued.example", got,
		"a proof is bound to the origin the wallet saw, not to the one configured now")

	// A session opened before the field, or one that never minted a DC
	// API object, falls back to the configuration - canonicalised, as
	// a browser emits it.
	client.cfg.Verifier.PublicURL = "https://VERIFIER.example:443/ui"
	got, err = client.dcAPIOriginFor(&cache.AuthorizationContext{})
	require.NoError(t, err)
	assert.Equal(t, "https://verifier.example", got)

	got, err = client.dcAPIOriginFor(nil)
	require.NoError(t, err)
	assert.Equal(t, "https://verifier.example", got)
}

// A reload and a resume both mint a fresh DC API request object, and
// expected_origins has to stay the origin the SESSION was opened with.
//
// Derived from the configuration each time, a public_url changed
// mid-session handed the wallet one origin while verification read back
// another - the proof built over the reissued one would be refused by the
// verifier that reissued it.
func TestAReissuedDCAPIRequestKeepsTheSessionsOrigin(t *testing.T) {
	client := &Client{cfg: &model.Cfg{Verifier: &model.Verifier{PublicURL: "https://verifier.example"}}}
	authCtx := &cache.AuthorizationContext{ZkDCAPIOrigin: "https://as-opened.example"}

	// What the reissue puts in expected_origins, and what verification
	// reads back, are the same value and stay so when the configuration
	// moves - which is the whole point.
	client.cfg.Verifier.PublicURL = "https://moved.example"
	reissued, err := client.dcAPIOriginFor(authCtx)
	require.NoError(t, err)
	verified, err := client.dcAPIOriginFor(authCtx)
	require.NoError(t, err)
	assert.Equal(t, reissued, verified)
	assert.Equal(t, "https://as-opened.example", reissued)

	// The configuration is still what a session with none falls back to,
	// so a deployment that never pinned one is unaffected.
	fresh, err := client.dcAPIOriginFor(&cache.AuthorizationContext{})
	require.NoError(t, err)
	assert.Equal(t, "https://moved.example", fresh)
}
