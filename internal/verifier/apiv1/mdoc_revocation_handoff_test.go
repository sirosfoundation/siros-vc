package apiv1

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/verifier/notify"
	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/mdoc"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/sirosfoundation/siros-vc/pkg/revocation"
	"github.com/sirosfoundation/siros-vc/pkg/trust"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const handoffMDDL = `{
	"format": "mso_mdoc",
	"doctype": "org.iso.18013.5.1.mDL",
	"claims": {"org.iso.18013.5.1": {
		"family_name": {"mandatory": true, "value_type": "tstr"}
	}}
}`

// recordingStatusChecker answers every status-list reference with a fixed status and remembers what it was asked.
type recordingStatusChecker struct {
	status revocation.Status
	refs   []*revocation.Reference
}

func (r *recordingStatusChecker) Supports(s revocation.Scheme) bool {
	return s == revocation.SchemeStatusList
}

func (r *recordingStatusChecker) Extract(claims map[string]any) *revocation.Reference {
	return revocation.ExtractStatusListReference(claims)
}

func (r *recordingStatusChecker) CheckStatus(_ context.Context, ref *revocation.Reference) (*revocation.CheckResult, error) {
	r.refs = append(r.refs, ref)
	return &revocation.CheckResult{Status: r.status, URI: ref.URI, Index: ref.Index}, nil
}

// issueHandoffMDoc issues a signed mdoc, with a status reference when status is set, as a vp_token.
func issueHandoffMDoc(t *testing.T, status *mdoc.MSOStatusList, transcript []byte, omitAuth bool) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Country: []string{"SE"}, Organization: []string{"Test Issuer"}, CommonName: "Test Document Signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	issuer, err := mdoc.NewIssuer(mdoc.IssuerConfig{
		SignerKey:        key,
		CertificateChain: []*x509.Certificate{cert},
		DefaultValidity:  time.Hour,
	})
	require.NoError(t, err)
	schema, err := mdoc.LoadMDDLSchema([]byte(handoffMDDL))
	require.NoError(t, err)
	deviceKey, err := mdoc.GenerateDeviceKeyPair(elliptic.P256())
	require.NoError(t, err)

	issued, err := issuer.Issue(&mdoc.IssuanceRequest{
		DocumentData:    []byte(`{"family_name":"Andersson"}`),
		DevicePublicKey: &deviceKey.PublicKey,
		Schema:          schema,
		Status:          status,
	})
	require.NoError(t, err)

	doc := issued.DocumentMdoc.Documents[0]
	response, err := mdoc.NewDeviceResponseBuilder(doc.DocType).
		WithIssuerSigned(&doc.IssuerSigned).
		WithDeviceKey(deviceKey).
		WithSessionTranscript(transcript).Build()
	require.NoError(t, err)
	if omitAuth {
		response.Documents[0].DeviceSigned.DeviceAuth = mdoc.DeviceAuthMdoc{}
	}
	raw, err := mdoc.EncodeDeviceResponse(response)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// postMDoc sends vpToken through VerificationDirectPost with revocation enabled and fail_open off.
func postMDoc(t *testing.T, status *mdoc.MSOStatusList, checker *recordingStatusChecker) error {
	t.Helper()
	return postHandoff(t, status, checker, "")
}

func postHandoff(t *testing.T, status *mdoc.MSOStatusList, checker *recordingStatusChecker, dcCase string) error {
	t.Helper()
	ctx := t.Context()

	client, _ := CreateTestClientWithMock(t, nil)
	log := logger.NewSimple("test")
	notifyService, err := notify.New(ctx, client.cfg, log)
	require.NoError(t, err)
	client.notify = notifyService
	client.trustEvaluator = trust.NewAllowAllEvaluator()

	failOpen := false
	client.cfg.Verifier.Revocation = &model.RevocationConfig{Enabled: true, FailOpen: &failOpen}
	client.revocationRegistry = revocation.NewRegistry(checker)

	const kid = "handoff-kid"
	_, ephemeralPubJWK, err := client.ephemeralEncryptionKey(ctx, kid)
	require.NoError(t, err)

	authCtx := &cache.AuthorizationContext{
		SessionID:                "handoff-session",
		State:                    "handoff-state",
		Nonce:                    "handoff-nonce",
		ClientID:                 "x509_san_dns:verifier.example.com",
		Scopes:                   []string{"mdl"},
		EphemeralEncryptionKeyID: kid,
	}
	authCtx.RequestObjectClientID, authCtx.RequestObjectNonce = authCtx.ClientID, authCtx.Nonce
	authCtx.ZkResponseURI = "https://verifier.example.com/verification/direct_post"
	dc := dcCase != ""
	if dc {
		client.cfg.Verifier.DigitalCredentials.Enable = true
		authCtx.ZkDCAPIOrigin = "https://verifier.example.com"
	}
	require.NoError(t, client.cacheService.AuthContext.Save(ctx, authCtx))
	thumbprint, err := ephemeralPubJWK.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	state := authCtx.State
	var transcript []byte
	if dc {
		state = "" // Appendix A has no state echo.
		origin, nonce := authCtx.ZkDCAPIOrigin, authCtx.Nonce
		switch dcCase {
		case "origin":
			origin = "https://other.example.com"
		case "nonce":
			nonce = "other-nonce"
		case "reader key":
			thumbprint[0] ^= 1
		}
		transcript, err = mdoc.BuildOID4VPDCAPISessionTranscript(origin, nonce, thumbprint)
	} else {
		transcript, err = mdoc.BuildOID4VPSessionTranscript(authCtx.ClientID, authCtx.Nonce, authCtx.ZkResponseURI, thumbprint)
	}
	require.NoError(t, err)
	vpToken := issueHandoffMDoc(t, status, transcript, dcCase == "missing device auth")

	body, err := json.Marshal(openid4vp.VPResponse{VPToken: map[string][]string{"mdl": {vpToken}}, State: state})
	require.NoError(t, err)
	encrypted, err := jwe.Encrypt(body, jwe.WithKey(jwa.ECDH_ES(), ephemeralPubJWK), jwe.WithContentEncryption(jwa.A256GCM()))
	require.NoError(t, err)

	_, err = client.VerificationDirectPost(ctx, &VerificationDirectPostRequest{Response: string(encrypted), DCAPI: dc})
	return err
}

func TestDCAPIMDocRequiresBoundDeviceAuth(t *testing.T) {
	require.NoError(t, postHandoff(t, nil, &recordingStatusChecker{}, "valid"))
	for _, mismatch := range []string{"origin", "nonce", "reader key", "missing device auth"} {
		t.Run(mismatch, func(t *testing.T) {
			require.ErrorContains(t, postHandoff(t, nil, &recordingStatusChecker{}, mismatch), "mDOC verification failed")
		})
	}
}

// The status the issuer signed into the MSO must reach the revocation registry,
// or a revoked mdoc is accepted without anyone noticing.
func TestVerificationDirectPost_MDocRevocationHandoff(t *testing.T) {
	const uri = "https://registry.example.com/statuslists/3"

	t.Run("valid credential is accepted and its reference reaches the registry", func(t *testing.T) {
		checker := &recordingStatusChecker{status: revocation.StatusValid}
		require.NoError(t, postMDoc(t, &mdoc.MSOStatusList{URI: uri, Idx: 42}, checker))

		require.Len(t, checker.refs, 1)
		assert.Equal(t, uri, checker.refs[0].URI)
		assert.Equal(t, int64(42), checker.refs[0].Index)
	})

	t.Run("legacy credential without status is accepted unchecked", func(t *testing.T) {
		checker := &recordingStatusChecker{status: revocation.StatusInvalid}
		require.NoError(t, postMDoc(t, nil, checker))
		assert.Empty(t, checker.refs)
	})

	for name, status := range map[string]revocation.Status{
		"revoked":   revocation.StatusInvalid,
		"suspended": revocation.StatusSuspended,
	} {
		t.Run(name+" credential is rejected", func(t *testing.T) {
			checker := &recordingStatusChecker{status: status}
			err := postMDoc(t, &mdoc.MSOStatusList{URI: uri, Idx: 7}, checker)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "has been "+status.String())
			require.Len(t, checker.refs, 1)
		})
	}
}

// Build the device signature from the issued wallet request, independently
// of the relying party's client ID, nonce and redirect URI.
func TestOIDCMDocUsesIssuedHandover(t *testing.T) {
	for _, mode := range []string{openid4vp.ResponseModeDirectPost, openid4vp.ResponseModeDirectPostJWT} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			client := newSigningTestClient(t)
			client.trustEvaluator = trust.NewAllowAllEvaluator()
			client.cfg.Verifier.Inbound.OpenID4VP = &model.OpenID4VPConfig{ResponseMode: mode}
			session := &cache.AuthorizationContext{
				SessionID: "oidc-mdoc", ClientID: "rp", Nonce: "rp-nonce", State: "rp-state",
				RequestObjectClientID: testRequestObjectClientID, RequestObjectNonce: "wallet-challenge",
				RedirectURI: "https://rp.example.org/cb", Scopes: []string{"openid", "mdl"},
				Status: cache.SessionStatusPending, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute).Unix(),
				DCQLQuery: &openid4vp.DCQL{Credentials: []openid4vp.CredentialQuery{{
					ID: "mdl", Format: openid4vp.FormatMsoMdoc,
					Meta: openid4vp.MetaQuery{DoctypeValue: "org.iso.18013.5.1.mDL"},
				}}},
			}
			require.NoError(t, client.cacheService.AuthContext.Create(ctx, session))
			_, err := client.GetOIDCRequestObject(ctx, &GetRequestObjectRequest{SessionID: session.SessionID})
			require.NoError(t, err)
			ro, err := client.GetRequestObject(ctx, session.SessionID)
			require.NoError(t, err)
			var thumbprint []byte
			if mode == openid4vp.ResponseModeDirectPostJWT {
				thumbprint, err = ro.ClientMetadata.JWKS.Keys[0].Thumbprint(crypto.SHA256)
				require.NoError(t, err)
			}
			transcript, err := mdoc.BuildOID4VPSessionTranscript(ro.ClientID, ro.Nonce, ro.ResponseURI, thumbprint)
			require.NoError(t, err)
			token := issueHandoffMDoc(t, nil, transcript, false)
			req := &DirectPostRequest{State: ro.State, VPToken: token}
			if mode == openid4vp.ResponseModeDirectPostJWT {
				body, err := json.Marshal(openid4vp.VPResponse{State: ro.State, VPToken: map[string][]string{"mdl": {token}}})
				require.NoError(t, err)
				enc, err := jwe.Encrypt(body, jwe.WithKey(jwa.ECDH_ES(), ro.ClientMetadata.JWKS.Keys[0]), jwe.WithContentEncryption(jwa.A256GCM()))
				require.NoError(t, err)
				req = &DirectPostRequest{Response: string(enc)}
			}
			_, err = client.ProcessDirectPost(ctx, req)
			require.NoError(t, err)
			stored, err := client.cacheService.AuthContext.GetByID(ctx, session.SessionID)
			require.NoError(t, err)
			require.NotEmpty(t, stored.Code)
			require.Equal(t, "Andersson", stored.VerifiedClaims["family_name"])
		})
	}
}
