package httpserver

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/sirosfoundation/siros-vc/internal/verifier/apiv1"
	"github.com/sirosfoundation/siros-vc/pkg/httphelpers"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/oauth2"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
)

// endpointOIDCDiscovery handles OpenID Provider Configuration requests
//
//	@Summary		OpenID Provider configuration
//	@ID				verifier-openid-configuration
//	@Description	The OpenID Connect Discovery document for this verifier, naming the authorization, token and userinfo endpoints and the algorithms each accepts.
//	@Tags			discovery
//	@Produce		json
//	@Success		200	{object}	apiv1.DiscoveryMetadata
//	@Router			/.well-known/openid-configuration [get]
func (s *Service) endpointOIDCDiscovery(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointOIDCDiscovery")
	defer span.End()

	metadata, err := s.apiv1.GetDiscoveryMetadata(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to get discovery metadata")
		return nil, err
	}

	c.Header("Content-Type", "application/json")
	return metadata, nil
}

// endpointJWKS handles JWKS requests
//
//	@Summary		JSON Web Key Set
//	@ID				verifier-jwks
//	@Description	The public keys a client uses to verify what this verifier signs, including its ID tokens and its signed request objects.
//	@Tags			discovery
//	@Produce		json
//	@Success		200	{object}	jose.JWKS
//	@Router			/jwks [get]
func (s *Service) endpointJWKS(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointJWKS")
	defer span.End()

	jwks, err := s.apiv1.GetJWKS(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to get JWKS")
		return nil, err
	}

	c.Header("Content-Type", "application/json")
	return jwks, nil
}

// endpointAuthorize handles OIDC authorization requests
func (s *Service) endpointAuthorize(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointAuthorize")
	defer span.End()

	s.log.Debug("endpointAuthorize called")

	// This URL answers with the verifier's own page or with the response
	// object, chosen by Accept, and every answer carries a presentation
	// session that is good once. A cache holding either would serve the
	// wrong media type to the next caller, or replay a spent session, so
	// say so here rather than in each branch below. Vary is appended so
	// the CORS handler's own Vary: Origin survives.
	c.Header("Cache-Control", "no-store")
	c.Writer.Header().Add("Vary", "Accept")

	// Parse request
	request := &apiv1.AuthorizeRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to bind authorization request")
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	// Process authorization request
	response, err := s.apiv1.Authorize(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Authorization failed")

		// Only redirect once the redirect_uri was matched to the client.
		if request.RedirectURI != "" && request.State != "" && !errors.Is(err, apiv1.ErrUntrustedRedirect) {
			// Use the actual OAuth error code if available
			errorCode := "server_error"
			if oauthErr, ok := errors.AsType[*apiv1.OAuthError](err); ok {
				errorCode = oauthErr.ErrorCode
			}
			if errorURL, parseErr := url.Parse(request.RedirectURI); parseErr == nil {
				q := errorURL.Query()
				q.Set("error", errorCode)
				q.Set("state", request.State)
				errorURL.RawQuery = q.Encode()
				c.Redirect(http.StatusFound, errorURL.String())
				return nil, nil
			}
		}

		c.AbortWithStatus(apiv1.GetHTTPStatus(err))
		return nil, nil
	}

	// An integrator that asked for data gets the response itself, and
	// renders the request on its own page: the authorization request URI,
	// the QR image URL, and where to poll are all already in it. Returning
	// it hands it to the JSON writer in service.go.
	//
	// Only when JSON is preferred over HTML, so that a browser - which
	// accepts application/json through its */* range - still gets the page.
	// Accept may arrive as several field lines, which RFC 9110 makes
	// equivalent to one comma-separated line. GetHeader reads only the
	// first, so "Accept: application/json;q=0.5" followed by
	// "Accept: text/html" would have been read as a preference for JSON.
	if httphelpers.PrefersJSON(strings.Join(c.Request.Header.Values("Accept"), ", ")) {
		return response, nil
	}

	// Render authorization page with QR code and DC API support
	templateData := gin.H{
		"SessionID":        response.SessionID,
		"QRCodeData":       response.QRCodeData,
		"DeepLinkURL":      template.URL(response.DeepLinkURL),
		"PollURL":          response.PollURL,
		"WalletLinks":      response.WalletLinks,
		"PreferredFormats": response.PreferredFormats,
		"ResponseMode":     response.ResponseMode,
		"Title":            response.Title,
		"Subtitle":         response.Subtitle,
		"PrimaryColor":     response.PrimaryColor,
		"SecondaryColor":   response.SecondaryColor,
		"Theme":            response.Theme,
		"CSSFile":          response.CSSFile,
		"LogoURL":          response.LogoURL,
		"RedirectURI":      request.RedirectURI,
		"Config": gin.H{
			"DigitalCredentials": gin.H{
				"Enable":          s.cfg.Verifier.DigitalCredentials.Enable,
				"AllowQRFallback": model.BoolVal(s.cfg.Verifier.DigitalCredentials.AllowQRFallback, true),
				"DeepLinkScheme":  s.cfg.Verifier.DigitalCredentials.DeepLinkScheme,
			},
			"CredentialDisplay": gin.H{
				"Enable":              s.cfg.Verifier.CredentialDisplay.Enable,
				"RequireConfirmation": s.cfg.Verifier.CredentialDisplay.RequireConfirmation,
			},
		},
	}

	c.HTML(http.StatusOK, "authorize_enhanced.html", templateData)

	return nil, nil
}

// endpointToken handles OIDC token requests
//
//	@Summary		Token
//	@ID				verifier-token
//	@Description	Exchanges the authorization code from /authorize for an ID token and an access token. BEWARE THE STATUS: an error is answered with 200 and a body carrying `error` and `error_description`, not with the 400 or 401 RFC 6749 section 5.2 requires, because the route writes any non-nil result as a success. A client must therefore look for `error` in the body rather than trust the status. Tracked as issue #73; this describes the endpoint as it behaves today.
//	@Tags			oauth2
//	@Accept			x-www-form-urlencoded
//	@Produce		json
//	@Success		200				{object}	apiv1.TokenResponse	"The tokens - or, today, an `error` body; see the description"
//	@Param			grant_type		formData	string				true	"`authorization_code`, the only grant accepted"
//	@Param			code			formData	string				true	"The code /authorize issued"
//	@Param			redirect_uri	formData	string				true	"The same value sent to /authorize"
//	@Param			client_id		formData	string				false	"The client this code was issued to"
//	@Param			client_secret	formData	string				false	"Required for a confidential client; a public client sends none"
//	@Param			code_verifier	formData	string				false	"The PKCE verifier; required whenever a challenge was sent"
//	@Router			/token [post]
func (s *Service) endpointToken(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointToken")
	defer span.End()

	s.log.Debug("endpointToken called")

	// Parse request
	request := &apiv1.TokenRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to bind token request")
		return s.tokenError("invalid_request", "Invalid request parameters"), nil
	}

	// Process token request
	response, err := s.apiv1.Token(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Token request failed")

		// Map errors to OAuth2 error codes
		errorCode := "server_error"
		switch err {
		case apiv1.ErrInvalidClient:
			errorCode = "invalid_client"
			c.Status(http.StatusUnauthorized)
		case apiv1.ErrInvalidGrant:
			errorCode = "invalid_grant"
		case apiv1.ErrUnsupportedGrantType:
			errorCode = "unsupported_grant_type"
		case apiv1.ErrInvalidRequest:
			errorCode = "invalid_request"
		}

		return s.tokenError(errorCode, err.Error()), nil
	}

	c.Header("Content-Type", "application/json")
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	return response, nil
}

// tokenError returns an OAuth2 error response
func (s *Service) tokenError(code string, description string) map[string]string {
	return map[string]string{
		"error":             code,
		"error_description": description,
	}
}

// endpointUserInfo handles OIDC UserInfo requests
//
//	@Summary		UserInfo
//	@ID				verifier-userinfo
//	@Description	The claims the wallet presented for the session an access token stands for. The token is the one /token issued; an invalid or expired one answers 401 with a WWW-Authenticate header.
//	@Tags			oauth2
//	@Produce		json
//	@Success		200				{object}	apiv1.UserInfoResponse
//	@Failure		401				{object}	oauth2.OAuthError	"Missing, malformed, invalid or expired access token"
//	@Param			Authorization	header		string				true	"`Bearer <access_token>`"
//	@Router			/userinfo [get]
func (s *Service) endpointUserInfo(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointUserInfo")
	defer span.End()

	s.log.Debug("endpointUserInfo called")

	// Parse request (binds Authorization header)
	request := &apiv1.UserInfoRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Info("UserInfo binding failed", "error", err)
		c.Header("WWW-Authenticate", "Bearer")
		return nil, oauth2.NewOAuthError("invalid_request", "missing or invalid Authorization header", http.StatusUnauthorized)
	}

	// Extract bearer token from Authorization header (RFC 7235: scheme is case-insensitive)
	parts := strings.SplitN(request.Authorization, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		span.SetStatus(codes.Error, "Invalid Authorization header")
		c.Header("WWW-Authenticate", "Bearer")
		return nil, oauth2.NewOAuthError("invalid_request", "invalid Authorization header format", http.StatusUnauthorized)
	}
	request.AccessToken = parts[1]

	response, err := s.apiv1.GetUserInfo(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "UserInfo request failed")

		if errors.Is(err, apiv1.ErrInvalidGrant) {
			c.Header("WWW-Authenticate", "Bearer error=\"invalid_token\"")
			return nil, oauth2.NewOAuthError("invalid_token", "access token is invalid or expired", http.StatusUnauthorized)
		}

		return nil, err
	}

	c.Header("Content-Type", "application/json")
	return response, nil
}
