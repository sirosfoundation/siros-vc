package httphelpers

import (
	"github.com/SUNET/vc/pkg/openid4vp"

	"github.com/gin-gonic/gin"
)

// SameOriginWrite reports whether a request that acts on the caller's
// session cookie came from this service's own page.
//
// It exists because `api_server.session_cookie.same_site: none` - which
// the embedded flow is the whole reason to set - makes the browser send
// that cookie with a request any site can make. A cookie-backed action is
// then reachable from a hostile page: a form POST is a simple request, so
// it is not preflighted and CORS never sees it, and a cross-site
// subresource GET is not preflighted either.
//
// Fetch Metadata answers it directly. Sec-Fetch-Site is set by the
// browser, cannot be set by a page, and every browser has sent it since
// 2020: same-origin is this service's own page, none is a user typing the
// address or opening a bookmark, and both site and cross-site are
// somebody else's page. A request from this service's page framed by
// another site still reports same-origin, because the frame's document IS
// this origin - which is exactly the embedded case this must keep working.
//
// Origin is the fallback for a client that sends no Fetch Metadata,
// compared through openid4vp.CanonicalOrigin so that a public_url written
// with an explicit :443, an uppercase host, an internationalized host or
// an IPv6 literal still matches the one spelling a browser emits.
//
// Neither header present is refused. A caller with no session cookie to
// spend is unaffected - this is only consulted where the cookie is what
// authorises the action - and a caller that genuinely has neither header
// can name what it is acting on explicitly instead.
func SameOriginWrite(c *gin.Context, publicURL string) bool {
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
	own, err := openid4vp.CanonicalOrigin(publicURL)
	if err != nil {
		return false
	}
	sent, err := openid4vp.CanonicalOrigin(origin)
	if err != nil {
		return false
	}
	return sent == own
}
