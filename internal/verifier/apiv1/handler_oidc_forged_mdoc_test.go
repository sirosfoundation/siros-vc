package apiv1

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A forged mDOC must not log anybody in.
//
// This is GHSA-jq89-345v-rgrm, reproduced. The OIDC login endpoint used to map
// its claims out of the raw vp_token with the claims EXTRACTOR, a parser: for
// an mDOC it read the data elements straight out of the CBOR and wrote them to
// session.VerifiedClaims without checking an issuer signature, the issuer's
// trust status, device binding or the session nonce. Anyone who could CBOR-
// encode a DeviceResponse could pick their own identity and be authenticated
// as it.
//
// The DeviceResponse below is exactly that: well-formed CBOR carrying
// "Forged", with an issuerAuth nobody signed. The assertion is not merely that
// the request fails - it is that the forged value never reaches the session.
func TestAForgedMDocDoesNotAuthenticate(t *testing.T) {
	client, _ := CreateTestClientWithMock(t, nil)
	ctx := t.Context()

	const (
		sessionID = "session-forged-mdoc"
		docType   = "eu.europa.ec.eudi.pid.1"
	)

	element, err := cbor.Marshal(map[string]any{
		"digestID":          uint64(0),
		"random":            []byte("0123456789abcdef"),
		"elementIdentifier": "family_name",
		"elementValue":      "Forged",
	})
	require.NoError(t, err)

	deviceResponse, err := cbor.Marshal(map[string]any{
		"version": "1.0",
		"status":  uint64(0),
		"documents": []any{map[string]any{
			"docType": docType,
			"issuerSigned": map[string]any{
				"nameSpaces": map[string]any{
					// Tag 24: a byte string wrapping the encoded element.
					docType: []any{cbor.Tag{Number: 24, Content: element}},
				},
				// A COSE_Sign1 shaped value over nothing, signed by nobody.
				"issuerAuth": []any{[]byte{}, map[any]any{}, nil, []byte{0x00}},
			},
		}},
	})
	require.NoError(t, err)
	forged := base64.RawURLEncoding.EncodeToString(deviceResponse)

	require.NoError(t, client.cacheService.AuthContext.Create(ctx, &cache.AuthorizationContext{
		SessionID:   sessionID,
		Status:      cache.SessionStatusPending,
		CreatedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(10 * time.Minute).Unix(),
		RedirectURI: "https://client.example.com/callback",
		State:       "client-state",
		Scopes:      []string{"openid", "pid"},
		DCQLQuery: &openid4vp.DCQL{Credentials: []openid4vp.CredentialQuery{{
			ID:     "pid",
			Format: openid4vp.FormatMsoMdoc,
			Meta:   openid4vp.MetaQuery{DoctypeValue: docType},
		}}},
	}))

	resp, err := client.ProcessDirectPost(ctx, &DirectPostRequest{
		State:   sessionID,
		VPToken: forged,
	})
	require.Error(t, err, "a forged mDOC was accepted by the OIDC login endpoint")
	assert.Nil(t, resp)

	session, err := client.cacheService.AuthContext.GetByID(ctx, sessionID)
	require.NoError(t, err)
	require.NotNil(t, session)

	assert.NotEqual(t, cache.SessionStatusCodeIssued, session.Status,
		"a forged mDOC minted an authorization code")
	assert.Empty(t, session.Code, "a forged mDOC minted an authorization code")
	assert.NotContains(t, flattenValues(session.VerifiedClaims), "Forged",
		"the forged data element reached the session's verified claims")
}

// flattenValues collects every scalar in a claims tree, so an assertion can
// ask whether a value is anywhere in it without knowing the mapping's shape.
func flattenValues(claims map[string]any) []any {
	var out []any
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, inner := range t {
				walk(inner)
			}
		case []any:
			for _, inner := range t {
				walk(inner)
			}
		default:
			out = append(out, v)
		}
	}
	walk(claims)
	return out
}
