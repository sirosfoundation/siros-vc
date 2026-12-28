package httpserver

import (
	"context"
	"net/http"

	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/internal/httphelpers"
	"github.com/sirosfoundation/siros-vc/internal/verifier/apiv1"

	"github.com/gin-gonic/gin"
)

// endpointVerificationRequestObject serves the signed request object.
//
//	@Summary		Request object
//	@ID				verifier-verification-request-object
//	@Description	The signed OpenID4VP authorization request a wallet fetches from the request_uri it scanned, as a compact JWT. RFC 9101 section 10.2 gives it the media type below; it is stated literally rather than as `plain`, which would publish text/plain and send a generated client looking for the wrong thing.
//	@Tags			openid4vp
//	@Produce		application/oauth-authz-req+jwt
//	@Success		200	{string}	string	"The signed request object"
//	@Param			id	query		string	true	"Identifies the cached request object. Required - this route takes no session_id, unlike the OIDC one"
//	@Router			/verification/request-object [get]
func (s *Service) endpointVerificationRequestObject(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointVerificationRequestObject called")

	request := &apiv1.VerificationRequestObjectRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		return nil, err
	}

	reply, err := s.apiv1.VerificationRequestObject(ctx, request)
	if err != nil {
		return nil, err
	}

	// Written raw, not returned through the generic renderer. reply is the
	// compact JAR, and RFC 9101 section 10.2 gives it the media type
	// application/oauth-authz-req+jwt; returning a plain string from here
	// hands it to c.JSON instead, which labels it application/json and wraps
	// it in quotes - so a wallet feeding the body straight to a compact-JWT
	// parser chokes on the leading quote. The apigw's copy of this endpoint
	// and the OIDC one next door both already do this; this was the one that
	// did not.
	c.Data(http.StatusOK, "application/oauth-authz-req+jwt", []byte(reply))
	return nil, nil
}

// endpointVerificationDirectPost receives the wallet's presentation.
//
//	@Summary		Direct post
//	@ID				verifier-verification-direct-post
//	@Description	Where the wallet posts its presentation. This endpoint takes the ENCRYPTED response only - VerificationDirectPostRequest has no vp_token member, so a plaintext presentation is not read. A wallet refusing instead sends error with error_description. The verifier checks the presentation and its trust before accepting it. A plain DC API refusal needs the session ID and refusal token from the initiating page.
//	@Tags			openid4vp
//	@Accept			x-www-form-urlencoded
//	@Produce		json
//	@Success		200					{object}	apiv1.VerificationDirectPostResponse
//	@Param			response			formData	string	false	"The encrypted response, per OpenID4VP"
//	@Param			error				formData	string	false	"Set instead of response when the wallet refuses"
//	@Param			error_description	formData	string	false	"Why it refused"
//	@Param			state				formData	string	false	"The request's state"
//	@Param			dc_api				formData	boolean	false	"The response arrived through the Digital Credentials API"
//	@Param			session_id			formData	string	false	"For a plain DC API refusal, the initiating tab's session ID"
//	@Param			dc_api_refusal_token	formData	string	false	"Token issued to the initiating page for a plain DC API refusal"
//	@Router			/verification/direct_post [post]
func (s *Service) endpointVerificationDirectPost(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointVerificationDirectPost called")

	request := &apiv1.VerificationDirectPostRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		return nil, err
	}

	if request.DCAPI && request.Response == "" && request.Error != "" {
		// A sibling tab can replace the cookie. The initiating page supplies
		// its own session ID and the verifier checks its per-interaction token.
		if !httphelpers.SameOriginWrite(c, s.cfg.Verifier.PublicURL) {
			return nil, helpers.NewErrorDetailsWithStatus("invalid_request",
				"the DC API refusal must come from the verifier page", http.StatusBadRequest)
		}
		request.SessionID = c.PostForm("session_id")
		request.DCAPIRefusalToken = c.PostForm("dc_api_refusal_token")
	}

	reply, err := s.apiv1.VerificationDirectPost(ctx, request)
	if err != nil {
		return nil, err
	}

	return reply, nil
}

// endpointVerificationCallback returns a finished verification.
//
//	@Summary		Verification callback
//	@ID				verifier-verification-callback
//	@Description	The browser-facing end of a verification: it always renders the callback page, whatever the caller asks for. A client that wants the claims as data reads /ui/result instead, which answers the same verification as JSON.
//	@Tags			openid4vp
//	@Produce		html
//	@Success		200				{string}	string	"The callback page"
//	@Param			response_code	query		string	true	"The code the direct post returned"
//	@Router			/verification/callback [get]
func (s *Service) endpointVerificationCallback(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointVerificationCallback called")

	request := &apiv1.VerificationCallbackRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		return nil, err
	}

	reply, err := s.apiv1.VerificationCallback(ctx, request)
	if err != nil {
		s.log.Error(err, "Failed to get verification callback reply")
	}

	c.HTML(http.StatusOK, "callback.html", reply)

	return nil, nil
}
