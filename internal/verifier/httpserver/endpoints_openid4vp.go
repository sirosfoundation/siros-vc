package httpserver

import (
	"context"
	"net/http"

	"github.com/sirosfoundation/siros-vc/internal/verifier/apiv1"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
)

// endpointOIDCRequestObject handles OpenID4VP request object retrieval (for OIDC flow)
//
//	@Summary		Request object for an OIDC session
//	@ID				verifier-oidc-request-object
//	@Description	The signed OpenID4VP request for a session started through /authorize, as a compact JWT. RFC 9101 section 10.2 gives it the media type below. This is what the QR code and the deep link point at.
//	@Tags			openid4vp
//	@Produce		application/oauth-authz-req+jwt
//	@Success		200			{string}	string	"The signed request object"
//	@Failure		404			{object}	nil		"Unknown session"
//	@Param			session_id	path		string	true	"Session id, as returned by /authorize"
//	@Router			/verification/request-object/{session_id} [get]
func (s *Service) endpointOIDCRequestObject(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointOIDCRequestObject")
	defer span.End()

	s.log.Debug("endpointOIDCRequestObject called")

	request := &apiv1.GetRequestObjectRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	// Get request object
	response, err := s.apiv1.GetOIDCRequestObject(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to get request object")

		if err == apiv1.ErrSessionNotFound {
			c.AbortWithStatus(http.StatusNotFound)
			return nil, nil
		}

		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	c.Header("Content-Type", "application/oauth-authz-req+jwt")
	c.String(http.StatusOK, response.RequestObject)
	return nil, nil
}

// endpointOIDCDirectPost handles OpenID4VP direct_post responses from wallet (for OIDC flow)
//
//	@Summary		Direct post for an OIDC session
//	@ID				verifier-oidc-direct-post
//	@Description	Where the wallet posts its presentation for a session started through /authorize. Always 200 with a JSON body, as OpenID4VP section 7.2 requires: a redirect would make the wallet's HTTP client follow it and spend the authorization code. A same-device web wallet gets redirect_uri in that body; a cross-device flow gets an empty object, and the tab that opened /authorize polls instead.
//	@Tags			openid4vp
//	@Accept			x-www-form-urlencoded
//	@Produce		json
//	@Success		200			{object}	map[string]string	"`redirect_uri` for a same-device flow, otherwise empty"
//	@Failure		400			{object}	map[string]string	"`error` and `error_description`"
//	@Param			vp_token	formData	string	false	"The presentation, per OpenID4VP"
//	@Param			response	formData	string	false	"The encrypted response, where the request asked for one"
//	@Param			state		formData	string	false	"The request's state"
//	@Router			/verification/oidc-direct_post [post]
func (s *Service) endpointOIDCDirectPost(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointOIDCDirectPost")
	defer span.End()

	s.log.Debug("endpointOIDCDirectPost called")

	// Parse request - httpHelpers.Binding.Request handles JSON, form-encoded, and query params
	request := &apiv1.DirectPostRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to bind direct_post request")
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	// Process VP token
	response, err := s.apiv1.ProcessDirectPost(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to process direct_post")

		// Return error response per OpenID4VP spec
		c.JSON(http.StatusBadRequest, map[string]string{
			"error":             "invalid_request",
			"error_description": err.Error(),
		})
		return nil, nil
	}

	// Per OpenID4VP spec Section 7.2, the direct_post response MUST be
	// 200 OK with a JSON body. A 302 would make the wallet HTTP client
	// follow the Location and consume the authorization code. Same-device
	// web wallets instead get redirect_uri in the JSON body; cross-device
	// flows omit it so the original /authorize tab can poll and redirect.
	if response.RedirectURI != "" {
		c.JSON(http.StatusOK, gin.H{
			"redirect_uri": response.RedirectURI,
		})
		return nil, nil
	}

	c.JSON(http.StatusOK, gin.H{})
	return nil, nil
}

// endpointOIDCCallback handles callback requests (for OIDC flow)
//
//	@Summary		Callback for an OIDC session
//	@ID				verifier-oidc-callback
//	@Description	Sends the browser on to the relying party once the wallet has answered, carrying through whichever of code or error it was given. Answers 200 with no body where the session names no redirect_uri.
//	@Tags			openid4vp
//	@Success		302		{string}	string	"Redirect to the relying party"
//	@Success		200		{object}	nil		"The session has no redirect_uri"
//	@Param			state	query		string	true	"The request's state; required"
//	@Param			code	query		string	false	"The authorization code to carry to the relying party"
//	@Param			error	query		string	false	"Carried instead of code when the flow failed"
//	@Router			/verification/oidc-callback [get]
func (s *Service) endpointOIDCCallback(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointOIDCCallback")
	defer span.End()

	s.log.Debug("endpointOIDCCallback called")

	request := &apiv1.CallbackRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to bind callback request")
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	response, err := s.apiv1.ProcessCallback(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to process callback")
		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	// Redirect to RP
	if response.RedirectURI != "" {
		c.Redirect(http.StatusFound, response.RedirectURI)
		return nil, nil
	}

	c.AbortWithStatus(http.StatusOK)
	return nil, nil
}

// endpointQRCode generates a QR code for a session
func (s *Service) endpointQRCode(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointQRCode")
	defer span.End()

	request := &apiv1.GetQRCodeRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	response, err := s.apiv1.GetQRCode(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to generate QR code")

		if err == apiv1.ErrSessionNotFound {
			c.AbortWithStatus(http.StatusNotFound)
			return nil, nil
		}

		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	c.Header("Content-Type", "image/png")
	c.Data(http.StatusOK, "image/png", response.ImageData)
	return nil, nil
}

// endpointPollSession polls the session status
func (s *Service) endpointPollSession(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointPollSession")
	defer span.End()

	request := &apiv1.PollSessionRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	response, err := s.apiv1.PollSession(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to poll session")

		if err == apiv1.ErrSessionNotFound {
			c.AbortWithStatus(http.StatusNotFound)
			return nil, nil
		}

		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	return response, nil
}
