package apiv1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/sirosfoundation/siros-vc/internal/verifier/notify"
	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/sirosfoundation/siros-vc/pkg/jose"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/sirosfoundation/siros-vc/pkg/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oidcShapedSession builds the session an OIDC-initiated flow actually
// leaves behind: the relying party's client_id and the OIDC nonce in
// ClientID and Nonce, and the request object's own challenge beside them.
func oidcShapedSession(t *testing.T, client *Client, kid string, audience, nonce string) (*cache.AuthorizationContext, string, string) {
	t.Helper()

	authCtx := &cache.AuthorizationContext{
		SessionID: "oidc-binding-session",
		State:     "oidc-binding-state",
		// What handler_oidc.go stores: the RP's client_id and the OIDC
		// nonce. Neither was ever shown to the wallet.
		ClientID: "my-rp",
		Nonce:    "the-oidc-nonce",
		// What the request object actually carried.
		RequestObjectNonce:       nonce,
		RequestObjectClientID:    audience,
		Scopes:                   []string{"pid"},
		EphemeralEncryptionKeyID: kid,
	}
	return authCtx, audience, nonce
}

// TestOIDCPresentationBindsToTheRequestObject reproduces the report in #120
// end to end.
//
// The wallet addresses its key binding JWT to the Client Identifier the
// request object advertised, which is what OpenID4VP asks of it. Before
// this change the verifier compared that against the OIDC relying party's
// client_id and refused the presentation:
//
//	VP Token validation failed for scope pid: audience validation failed:
//	audience mismatch: expected my-rp, got x509_san_dns:verifier.example.com
func TestOIDCPresentationBindsToTheRequestObject(t *testing.T) {
	ctx := t.Context()

	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client, _ := CreateTestClientWithMock(t, nil)
	log := logger.NewSimple("test")
	notifyService, _ := notify.New(ctx, client.cfg, log)
	client.notify = notifyService
	openid4vpClient, _ := openid4vp.New(ctx, &openid4vp.Config{})
	client.openid4vp = openid4vpClient
	client.jwtTrustVerifier = trust.NewJWTTrustVerifier(trust.JWTTrustVerifierConfig{
		TrustEvaluator: trust.NewAllowAllEvaluator(),
		JWKSResolver:   trust.NewJWKSKeyResolver(trust.JWKSResolverConfig{}),
		ParseX5C:       func(x5cRaw any) ([]*x509.Certificate, error) { return jose.ParseX5CHeader(x5cRaw) },
		ParseJWK:       jose.ParseJWKToPublicKey,
		Log:            log,
	})

	kid := "oidc-binding-kid"
	_, ephemeralPubJWK, err := client.ephemeralEncryptionKey(ctx, kid)
	require.NoError(t, err)

	// What the wallet was given, derived the same way the request object
	// derives it rather than written out by hand.
	advertised, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)
	require.NotEqual(t, "my-rp", advertised,
		"the test is vacuous unless the two identifiers actually differ")

	const requestObjectNonce = "the-request-object-challenge"
	authCtx, audience, nonce := oidcShapedSession(t, client, kid, advertised, requestObjectNonce)
	require.NoError(t, client.cacheService.AuthContext.Save(ctx, authCtx))

	vpToken := createTestSDJWT(t, sigKey, map[string]any{"given_name": "John"}, nonce, audience)

	vpResponseBytes, err := json.Marshal(openid4vp.VPResponse{
		VPToken: map[string][]string{"pid": {vpToken}},
		State:   authCtx.State,
	})
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(vpResponseBytes,
		jwe.WithKey(jwa.ECDH_ES(), ephemeralPubJWK),
		jwe.WithContentEncryption(jwa.A256GCM()),
	)
	require.NoError(t, err)

	resp, err := client.VerificationDirectPost(ctx, &VerificationDirectPostRequest{
		Response: string(encrypted),
	})
	require.NoError(t, err, "a presentation addressed to the advertised client_id must be accepted")
	require.NotNil(t, resp)
}

// TestOIDCPresentationAddressedToTheRelyingPartyIsRefused is the other half:
// the fix moves which value the audience must equal, it does not stop the
// audience being checked. A presentation addressed to the OIDC client_id -
// which is what an attacker replaying from a different deployment's session
// would carry - is still refused.
func TestOIDCPresentationAddressedToTheRelyingPartyIsRefused(t *testing.T) {
	ctx := t.Context()

	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client, _ := CreateTestClientWithMock(t, nil)
	log := logger.NewSimple("test")
	notifyService, _ := notify.New(ctx, client.cfg, log)
	client.notify = notifyService
	openid4vpClient, _ := openid4vp.New(ctx, &openid4vp.Config{})
	client.openid4vp = openid4vpClient
	client.jwtTrustVerifier = trust.NewJWTTrustVerifier(trust.JWTTrustVerifierConfig{
		TrustEvaluator: trust.NewAllowAllEvaluator(),
		JWKSResolver:   trust.NewJWKSKeyResolver(trust.JWKSResolverConfig{}),
		ParseX5C:       func(x5cRaw any) ([]*x509.Certificate, error) { return jose.ParseX5CHeader(x5cRaw) },
		ParseJWK:       jose.ParseJWKToPublicKey,
		Log:            log,
	})

	kid := "oidc-binding-refusal-kid"
	_, ephemeralPubJWK, err := client.ephemeralEncryptionKey(ctx, kid)
	require.NoError(t, err)

	advertised, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	const requestObjectNonce = "the-request-object-challenge"
	authCtx, _, _ := oidcShapedSession(t, client, kid, advertised, requestObjectNonce)
	require.NoError(t, client.cacheService.AuthContext.Save(ctx, authCtx))

	// Addressed to the relying party, which is exactly what the old code
	// demanded and what no wallet sends.
	vpToken := createTestSDJWT(t, sigKey, map[string]any{"given_name": "John"}, requestObjectNonce, "my-rp")

	vpResponseBytes, err := json.Marshal(openid4vp.VPResponse{
		VPToken: map[string][]string{"pid": {vpToken}},
		State:   authCtx.State,
	})
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(vpResponseBytes,
		jwe.WithKey(jwa.ECDH_ES(), ephemeralPubJWK),
		jwe.WithContentEncryption(jwa.A256GCM()),
	)
	require.NoError(t, err)

	_, err = client.VerificationDirectPost(ctx, &VerificationDirectPostRequest{
		Response: string(encrypted),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "audience")
}

// TestOIDCPresentationWithTheOIDCNonceIsRefused covers the second half of
// #120. The OIDC nonce is not the request object's challenge, and a
// presentation answering it has answered nothing this session asked.
//
// Before the change the validator was given the OIDC nonce as the expected
// value. Since the OIDC nonce parameter is optional, a relying party that
// omitted it left the expected nonce empty and VPTokenValidator skipped the
// freshness check altogether.
func TestOIDCPresentationWithTheOIDCNonceIsRefused(t *testing.T) {
	ctx := t.Context()

	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client, _ := CreateTestClientWithMock(t, nil)
	log := logger.NewSimple("test")
	notifyService, _ := notify.New(ctx, client.cfg, log)
	client.notify = notifyService
	openid4vpClient, _ := openid4vp.New(ctx, &openid4vp.Config{})
	client.openid4vp = openid4vpClient
	client.jwtTrustVerifier = trust.NewJWTTrustVerifier(trust.JWTTrustVerifierConfig{
		TrustEvaluator: trust.NewAllowAllEvaluator(),
		JWKSResolver:   trust.NewJWKSKeyResolver(trust.JWKSResolverConfig{}),
		ParseX5C:       func(x5cRaw any) ([]*x509.Certificate, error) { return jose.ParseX5CHeader(x5cRaw) },
		ParseJWK:       jose.ParseJWKToPublicKey,
		Log:            log,
	})

	kid := "oidc-nonce-refusal-kid"
	_, ephemeralPubJWK, err := client.ephemeralEncryptionKey(ctx, kid)
	require.NoError(t, err)

	advertised, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	authCtx, _, _ := oidcShapedSession(t, client, kid, advertised, "the-request-object-challenge")
	require.NoError(t, client.cacheService.AuthContext.Save(ctx, authCtx))

	// Answers the OIDC nonce, which the wallet never saw.
	vpToken := createTestSDJWT(t, sigKey, map[string]any{"given_name": "John"}, "the-oidc-nonce", advertised)

	vpResponseBytes, err := json.Marshal(openid4vp.VPResponse{
		VPToken: map[string][]string{"pid": {vpToken}},
		State:   authCtx.State,
	})
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(vpResponseBytes,
		jwe.WithKey(jwa.ECDH_ES(), ephemeralPubJWK),
		jwe.WithContentEncryption(jwa.A256GCM()),
	)
	require.NoError(t, err)

	_, err = client.VerificationDirectPost(ctx, &VerificationDirectPostRequest{
		Response: string(encrypted),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonce")
}

// TestPresentationAgainstASessionWithNoChallengeIsRefused covers the
// fail-closed path at the SD-JWT branch.
//
// A session carrying no request-object challenge cannot say what the
// presentation should have answered. The validator skips the nonce check
// entirely when the expected value is empty, so passing one through would
// turn "we never issued a challenge" into "the challenge was met".
func TestPresentationAgainstASessionWithNoChallengeIsRefused(t *testing.T) {
	ctx := t.Context()

	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	client, _ := CreateTestClientWithMock(t, nil)
	log := logger.NewSimple("test")
	notifyService, _ := notify.New(ctx, client.cfg, log)
	client.notify = notifyService
	openid4vpClient, _ := openid4vp.New(ctx, &openid4vp.Config{})
	client.openid4vp = openid4vpClient
	client.jwtTrustVerifier = trust.NewJWTTrustVerifier(trust.JWTTrustVerifierConfig{
		TrustEvaluator: trust.NewAllowAllEvaluator(),
		JWKSResolver:   trust.NewJWKSKeyResolver(trust.JWKSResolverConfig{}),
		ParseX5C:       func(x5cRaw any) ([]*x509.Certificate, error) { return jose.ParseX5CHeader(x5cRaw) },
		ParseJWK:       jose.ParseJWKToPublicKey,
		Log:            log,
	})

	kid := "no-challenge-kid"
	_, ephemeralPubJWK, err := client.ephemeralEncryptionKey(ctx, kid)
	require.NoError(t, err)

	advertised, err := client.cfg.Verifier.VerifierClientID(client.pkiSigningCert)
	require.NoError(t, err)

	authCtx, _, _ := oidcShapedSession(t, client, kid, advertised, "the-request-object-challenge")
	// A session that predates the stored binding, or was never published.
	authCtx.RequestObjectNonce = ""
	require.NoError(t, client.cacheService.AuthContext.Save(ctx, authCtx))

	// A presentation that is correct in every other respect. It still has
	// to be refused: there is nothing to check it against.
	vpToken := createTestSDJWT(t, sigKey, map[string]any{"given_name": "John"}, "the-oidc-nonce", advertised)

	vpResponseBytes, err := json.Marshal(openid4vp.VPResponse{
		VPToken: map[string][]string{"pid": {vpToken}},
		State:   authCtx.State,
	})
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(vpResponseBytes,
		jwe.WithKey(jwa.ECDH_ES(), ephemeralPubJWK),
		jwe.WithContentEncryption(jwa.A256GCM()),
	)
	require.NoError(t, err)

	_, err = client.VerificationDirectPost(ctx, &VerificationDirectPostRequest{
		Response: string(encrypted),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "request-object challenge")
}
