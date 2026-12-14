package httpserver

import (
	"net/http"

	"github.com/sirosfoundation/siros-vc/pkg/httphelpers"

	"github.com/gin-gonic/gin"
)

// ownPageOnly refuses a /user request that cannot be shown to come from a
// page this gateway serves.
//
// The /user endpoints read their subject from oauth_user_session, the
// cookie the browser attaches by itself, and they are not read-only:
// /user/lookup records the holder's CONSENT for the request_uri the
// session names, and /user/cancel clears the session. SameSite would
// normally keep another origin from spending that cookie, but
// api_server.session_cookie.same_site may be "none" - driving this flow
// from another site's page is the reason the key exists - and then it
// keeps out nothing. A form POST is a simple request, so no preflight
// stands in the way and CORS never sees it, and a cross-site subresource
// GET is not preflighted either: a hostile page could consent on the
// victim's behalf, or cancel their issuance, without knowing anything
// about the session.
//
// Only this group. The sibling endpoints on the same session - authorize
// and the consent callback - are top-level navigations an identity
// provider sends the browser back with, which report cross-site by
// design; gating those would break every federated login.
func (s *Service) ownPageOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		if httphelpers.SameOriginWrite(c, s.cfg.APIGW.PublicURL) {
			c.Next()
			return
		}
		s.log.Warn("a /user request was not from this gateway's own page",
			"path", c.Request.URL.Path, "sec_fetch_site", c.GetHeader("Sec-Fetch-Site"), "origin", c.GetHeader("Origin"))
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
			"title": "cross_origin_user_session",
			"details": "this endpoint acts on the session cookie of the browser that sends it, " +
				"which is only done for a request from this gateway's own page",
		}})
	}
}
