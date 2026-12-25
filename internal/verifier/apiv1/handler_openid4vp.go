package apiv1

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

func (c *Client) oidcResponseURI() (string, error) {
	return url.JoinPath(c.cfg.Verifier.PublicURL, "/verification/oidc-direct_post")
}

// CreateRequestObject creates and signs an OpenID4VP request object
func (c *Client) CreateRequestObject(ctx context.Context, sessionID string, dcqlQuery *openid4vp.DCQL, nonce, clientID string, transactionData []openid4vp.TransactionData) (string, error) {
	ctx, span := c.tracer.Start(ctx, "apiv1:create_request_object")
	defer span.End()

	// This request object is served behind the QR code and the same-device
	// link, so it must never carry a dc_api mode - see
	// OIDCRelyingPartyResponseMode for why, and for the precedence between
	// the setting that belongs to this flow and the legacy derivation.
	responseMode := c.cfg.Verifier.OIDCRelyingPartyResponseMode()

	// Create request object
	// Use the OIDC direct_post endpoint which does not require a browser session,
	// so that external wallets can POST the VP token back.
	responseURI, err := c.oidcResponseURI()
	if err != nil {
		c.log.Error(err, "Failed to construct response URI")
		return "", err
	}
	// The Client Identifier comes from the session, not from the
	// certificate this replica happens to hold.
	//
	// Recomputing it here let a rollout serve a signed request object
	// naming certificate B for a session that recorded certificate A, so
	// the wallet addressed its presentation to B and the response was
	// then checked against A. What a session advertised is decided once
	// and read back everywhere after.
	if clientID == "" {
		return "", fmt.Errorf("no client id to put in the request object for session %s", sessionID)
	}

	// And it has to be one this instance can actually sign as.
	//
	// Under client_id_scheme x509_hash the Client Identifier IS a hash of
	// the signing certificate, and the wallet checks it: it hashes the
	// x5c leaf and compares. Advertising the identifier this session was
	// published with while signing with a certificate that rotated under
	// it produces a request object every conforming wallet refuses, for a
	// reason visible only to the wallet.
	//
	// Refused here instead, where it names the cause. The session is lost
	// either way - it was published against a certificate this instance
	// no longer has - but the operator sees why, and the holder gets a
	// fresh session rather than a wallet error.
	signableAs, err := c.cfg.Verifier.VerifierClientID(c.pkiSigningCert)
	if err != nil {
		return "", fmt.Errorf("failed to determine the client id this verifier signs as: %w", err)
	}
	if clientID != signableAs {
		return "", fmt.Errorf(
			"session %s was published as client id %q, but this instance signs as %q: the certificate changed after the session started",
			sessionID, clientID, signableAs)
	}

	// Encode transaction data structs into base64url strings for the wire format
	var encodedTxData []string
	for i, td := range transactionData {
		encoded, err := td.Base64Encode()
		if err != nil {
			return "", fmt.Errorf("encoding transaction_data[%d]: %w", i, err)
		}
		encodedTxData = append(encodedTxData, encoded)
	}

	requestObject := &openid4vp.RequestObject{
		ISS:             c.cfg.Verifier.Outbound.OIDCProvider.Issuer,
		AUD:             "https://self-issued.me/v2",
		IAT:             time.Now().Unix(),
		ResponseType:    "vp_token",
		ClientID:        clientID,
		Nonce:           nonce,
		ResponseMode:    responseMode,
		ResponseURI:     responseURI,
		State:           sessionID,
		DCQLQuery:       dcqlQuery,
		TransactionData: encodedTxData,
		VerifierInfo:    c.registrationCertificate.VerifierInfo(),
	}

	// vp_formats_supported is REQUIRED in client_metadata when the wallet
	// has no other way to learn it (OpenID4VP 1.0 section 11.1), so it is
	// always sent - not, as before, only when the Digital Credentials API
	// happened to be enabled, which is an unrelated switch. An operator who
	// never configured preferred_vp_formats previously got a request object
	// missing a required member, and nothing said so.
	requestObject.ClientMetadata = &openid4vp.ClientMetadata{
		VPFormatsSupported: vpFormatsOrDefault(c.cfg.Verifier.PreferredVPFormats),
	}

	// A response mode ending in .jwt asks the wallet to encrypt its response,
	// which it can only do with a key. This path previously sent neither a
	// key nor the encryption parameters, so a conformant wallet rejected the
	// request before it got as far as the credential query.
	//
	// The key is stored under the session ID, and VerificationDirectPost
	// looks the private half up by the kid in the JWE header, so the two
	// halves meet without extra plumbing.
	if responseModeRequiresEncryption(responseMode) {
		if c.cacheService == nil || c.cacheService.EphemeralEncryptionKey == nil {
			// Better a named error than a nil dereference: response_mode
			// asks the wallet to encrypt, and without a key cache we cannot
			// give it anything to encrypt to.
			return "", fmt.Errorf("response_mode %q requires encryption but no ephemeral key cache is configured", responseMode)
		}

		// Reuse any key already held for this session. A request object can
		// be built more than once for the same session - GetOIDCRequestObject
		// rebuilds and re-signs on every call - and regenerating would
		// replace the private key under an unchanged kid, stranding a wallet
		// that still holds an earlier request object.
		_, ephemeralPublicJWK, err := c.ephemeralEncryptionKey(ctx, sessionID)
		if err != nil {
			c.log.Error(err, "Failed to generate ephemeral encryption key")
			return "", fmt.Errorf("generating ephemeral encryption key: %w", err)
		}

		if requestObject.ClientMetadata == nil {
			requestObject.ClientMetadata = &openid4vp.ClientMetadata{}
		}
		requestObject.ClientMetadata.JWKS = &openid4vp.Keys{Keys: []jwk.Key{ephemeralPublicJWK}}
		requestObject.ClientMetadata.EncryptedResponseEncValuesSupported = []string{"A256GCM", "A128GCM"}
		// Off unless a deployment opts in - see OpenID4VPCompat.
		if c.cfg.SendLegacyJARMEncryptionParams() {
			requestObject.ClientMetadata.AuthorizationEncryptedResponseALG = "ECDH-ES"
			requestObject.ClientMetadata.AuthorizationEncryptedResponseENC = "A256GCM"
		}
	}

	// Sign the request object with X.509 certificate chain for x509_san_dns verification
	signedJWT, err := c.wireRequestObject(requestObject).Sign(ctx, c.pkiSigner, c.pkiSignerChain)
	if err != nil {
		c.log.Error(err, "Failed to sign request object")
		return "", err
	}

	// Cache the request object
	// Same TTL the cache was built with. A literal here expired the request
	// object before the presentation window it belongs to (SUNET/vc#756).
	c.cacheService.RequestObject.SetWithTTL(ctx, sessionID, requestObject, cache.PresentationScopedTTL(c.cfg, 5*time.Minute))

	if c.vpMetrics != nil {
		c.vpMetrics.RequestsCreated.Add(ctx, 1)
	}

	return signedJWT, nil
}

// GetRequestObject retrieves a request object by session ID
func (c *Client) GetRequestObject(ctx context.Context, sessionID string) (*openid4vp.RequestObject, error) {
	ctx, span := c.tracer.Start(ctx, "apiv1:get_request_object")
	defer span.End()

	val, ok := c.cacheService.RequestObject.Get(ctx, sessionID)
	if !ok {
		return nil, ErrNotFound
	}

	return val, nil
}

// GetPollStatus returns the current status of a session for polling
func (c *Client) GetPollStatus(ctx context.Context, sessionID string) (*SessionPollResponse, error) {
	ctx, span := c.tracer.Start(ctx, "apiv1:get_poll_status")
	defer span.End()

	authCtx, err := c.cacheService.AuthContext.GetByID(ctx, sessionID)
	if err != nil {
		c.log.Error(err, "Failed to get session")
		return nil, ErrServerError
	}
	if authCtx == nil {
		return nil, ErrNotFound
	}

	response := &SessionPollResponse{
		SessionID: authCtx.SessionID,
		Status:    string(authCtx.Status),
	}

	// Include authorization code if available
	if authCtx.Status == "code_issued" && authCtx.Code != "" {
		response.AuthorizationCode = authCtx.Code
		response.RedirectURI = authCtx.RedirectURI
		response.State = authCtx.State
	}

	return response, nil
}

// SessionPollResponse represents the response from polling a session
type SessionPollResponse struct {
	SessionID         string `json:"session_id"`
	Status            string `json:"status"`
	AuthorizationCode string `json:"authorization_code,omitempty"`
	RedirectURI       string `json:"redirect_uri,omitempty"`
	State             string `json:"state,omitempty"`
}

// responseModeRequiresEncryption reports whether a response mode obliges the
// wallet to encrypt its response to us.
//
// OpenID4VP spells these as a ".jwt" suffix: dc_api.jwt and direct_post.jwt
// are the encrypted forms of dc_api and direct_post. Matching on the suffix
// rather than listing the two keeps a future encrypted mode from silently
// falling through to the unencrypted branch.
func responseModeRequiresEncryption(responseMode string) bool {
	return strings.HasSuffix(responseMode, ".jwt")
}

// wireRequestObject returns the request object as it is sent to the wallet.
//
// With openid4vp_compat.compact_w3c_type_values it is a copy whose W3C
// type_values are compact terms, for wallets that match a credential's own
// type array. The object passed in is never modified: the cached request
// object and the session keep the expanded form the response check matches.
//
// Not the Digital Credentials API request, which is signed through here too:
// VerificationRequestObject serves whatever dcAPIAuthorizationRequest cached. The
// compatibility this buys is one wallet's, reached by request_uri; a browser-mediated
// request goes to whichever wallet the platform picks, and handing that one compact
// terms where it expects expanded IRIs loses it the credential.
func (c *Client) wireRequestObject(requestObject *openid4vp.RequestObject) *openid4vp.RequestObject {
	if requestObject == nil || requestObject.DCQLQuery == nil || !c.cfg.CompactW3CTypeValues() {
		return requestObject
	}
	if requestObject.ResponseMode == openid4vp.ResponseModeDCAPIJWT {
		return requestObject
	}
	wire := *requestObject
	wire.DCQLQuery = requestObject.DCQLQuery.WithCompactW3CTypeValues()
	return &wire
}
