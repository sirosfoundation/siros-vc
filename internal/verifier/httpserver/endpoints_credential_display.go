package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/SUNET/vc/internal/verifier/apiv1"
	"github.com/SUNET/vc/pkg/helpers"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
)

// endpointSessionPreference handles session preference updates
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
		if !sameOriginWrite(c, s.cfg.Verifier.PublicURL) {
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

// endpointCredentialDisplay shows the credential display page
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

// endpointConfirmCredentialDisplay handles confirmation from credential display page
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

// sameOriginWrite reports whether this request demonstrably came from a
// page this verifier serves.
//
// It exists for writes that read their subject from the session COOKIE,
// which a browser attaches by itself: without a same-origin signal such a
// write is performed on whatever session the victim happens to hold, at
// the choosing of whatever page sent the request. SameSite would normally
// stop that, but api_server.session_cookie.same_site may be "none" -
// embedding the flow in another origin's page is the reason the key
// exists - and then it stops nothing.
//
// Fetch Metadata first, because it is the one signal a page cannot forge
// and every browser since 2020 sends:
//
//   - "same-origin" is this verifier's own page;
//   - "none" is a user-initiated load with no initiating page at all - a
//     typed URL or a bookmark - which no other site caused;
//   - "cross-site" and "same-site" are another origin, including a
//     sibling subdomain, which a cookie with a Domain attribute reaches.
//
// Origin is the fallback for a client that sends no Fetch Metadata. A
// request carrying neither cannot be shown to be same-origin, so it is
// not: the alternative is to treat the absence of a header as permission,
// which is what an attacker would arrange if they could.
func sameOriginWrite(c *gin.Context, publicURL string) bool {
	switch c.GetHeader("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
		// No Fetch Metadata; fall through to Origin.
	default:
		return false
	}

	origin := c.GetHeader("Origin")
	if origin == "" || publicURL == "" {
		return false
	}
	own, err := url.Parse(publicURL)
	if err != nil {
		return false
	}
	sent, err := url.Parse(origin)
	if err != nil {
		return false
	}
	// Scheme and host, which is all an origin is. Compared case-insensitively
	// on the scheme and host, as RFC 6454 serialises them in lower case but a
	// configured public_url need not be written that way.
	return strings.EqualFold(sent.Scheme, own.Scheme) && strings.EqualFold(sent.Host, own.Host)
}
