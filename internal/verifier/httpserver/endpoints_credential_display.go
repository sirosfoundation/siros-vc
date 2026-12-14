package httpserver

import (
	"context"
	"net/http"

	"github.com/sirosfoundation/siros-vc/internal/verifier/apiv1"
	"github.com/sirosfoundation/siros-vc/pkg/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/httphelpers"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
)

// endpointSessionPreference records a choice made on the page.
//
//	@Summary		Set a session preference
//	@ID				verifier-session-preference
//	@Description	Records a choice the operator made for the session in progress, such as the credential format to ask for, so the request built next reflects it.
//	@Tags			openid4vp
//	@Accept			json
//	@Produce		json
//	@Success		200		{object}	apiv1.UpdateSessionPreferenceResponse
//	@Param			request	body		apiv1.UpdateSessionPreferenceRequest	true	"The preference to record"
//	@Router			/verification/session-preference [post]
func (s *Service) endpointSessionPreference(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointSessionPreference")
	defer span.End()

	request := &apiv1.UpdateSessionPreferenceRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to bind session preference request")
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	if request.SessionID == "" {
		// Compatibility fallback for callers that predate session_id in the
		// body (e.g. credential_display.html). The cookie is per-origin and
		// shared across tabs, so it can steer the flag onto the wrong
		// authorization context if two tabs are open at once - callers that
		// know their session_id must send it explicitly.
		//
		// And only for a request this verifier's own page made. The
		// fallback takes the session from an AMBIENT credential, which is
		// precisely what a browser attaches to a cross-site form post: with
		// api_server.session_cookie.same_site set to "none" - which the
		// embedded flow is the reason to set - a page on any origin could
		// otherwise post a form here and turn on wallet_follows_redirect for
		// a session it cannot name and does not own, sending the victim's
		// presentation down the same-device path. No preflight stands in the
		// way, because a form post is a simple request.
		//
		// Refused rather than quietly ignored: a caller that reaches this
		// without a session_id is either the hostile case or a first-party
		// page that must start sending one, and both want to be told.
		if !httphelpers.SameOriginWrite(c, s.cfg.Verifier.PublicURL) {
			err := helpers.NewErrorDetailsWithStatus("cross_origin_session_preference",
				"a session preference without session_id is taken from this verifier's session cookie, which is only done for a request from its own page",
				http.StatusForbidden)
			span.SetStatus(codes.Error, err.Error())
			s.log.Error(err, "cross-origin session preference refused the cookie fallback",
				"origin", c.GetHeader("Origin"), "sec_fetch_site", c.GetHeader("Sec-Fetch-Site"))
			return nil, err
		}
		session := sessions.Default(c)
		if sessionID, ok := session.Get("session_id").(string); ok && sessionID != "" {
			request.SessionID = sessionID
		}
	}

	response, err := s.apiv1.UpdateSessionPreference(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to update session preference")
		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	return response, nil
}

// endpointCredentialDisplay shows what the wallet presented.
//
//	@Summary		Credential display page
//	@ID				verifier-credential-display
//	@Description	The page showing what the wallet presented, for a deployment that asks the user to confirm before the claims are released. Confirmation is posted to /verification/confirm/{session_id}.
//	@Tags			openid4vp
//	@Produce		html
//	@Success		200			{string}	string	"The display page"
//	@Failure		404			{object}	nil		"Unknown session"
//	@Param			session_id	path		string	true	"Session id, as returned by /authorize"
//	@Router			/verification/display/{session_id} [get]
func (s *Service) endpointCredentialDisplay(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointCredentialDisplay")
	defer span.End()

	request := &apiv1.GetCredentialDisplayDataRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	// Get display data
	response, err := s.apiv1.GetCredentialDisplayData(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to get credential display data")

		if err == apiv1.ErrSessionNotFound {
			c.AbortWithStatus(http.StatusNotFound)
			return nil, nil
		}

		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	// Render credential display page
	c.HTML(http.StatusOK, "credential_display.html", gin.H{
		"SessionID":         response.SessionID,
		"VPToken":           response.VPToken,
		"Claims":            response.Claims,
		"ClientID":          response.ClientID,
		"RedirectURI":       response.RedirectURI,
		"State":             response.State,
		"ShowRawCredential": response.ShowRawCredential,
		"ShowClaims":        response.ShowClaims,
		"PrimaryColor":      response.PrimaryColor,
		"SecondaryColor":    response.SecondaryColor,
	})

	return nil, nil
}

// endpointConfirmCredentialDisplay records the user's answer.
//
//	@Summary		Confirm a displayed credential
//	@ID				verifier-confirm-credential-display
//	@Description	Records whether the user accepted what the display page showed. Declining ends the session, and the relying party is told it was refused.
//	@Tags			openid4vp
//	@Accept			json
//	@Produce		json
//	@Success		200			{object}	apiv1.ConfirmCredentialDisplayResponse
//	@Failure		404			{object}	nil	"Unknown session"
//	@Param			session_id	path		string	true	"Session id, as returned by /authorize"
//	@Param			request		body		apiv1.ConfirmCredentialDisplayRequest	true	"The user's answer"
//	@Router			/verification/confirm/{session_id} [post]
func (s *Service) endpointConfirmCredentialDisplay(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointConfirmCredentialDisplay")
	defer span.End()

	request := &apiv1.ConfirmCredentialDisplayRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to bind confirmation request")
		c.AbortWithStatus(http.StatusBadRequest)
		return nil, nil
	}

	response, err := s.apiv1.ConfirmCredentialDisplay(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "Failed to confirm credential display")

		if err == apiv1.ErrSessionNotFound {
			c.AbortWithStatus(http.StatusNotFound)
			return nil, nil
		}

		c.AbortWithStatus(http.StatusInternalServerError)
		return nil, nil
	}

	// Return redirect URI for the client to use
	return response, nil
}
