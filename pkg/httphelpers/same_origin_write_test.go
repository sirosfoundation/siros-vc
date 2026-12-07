package httphelpers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

// SameOriginWrite is what stands between a cookie-backed write and a page
// on another origin, once the session cookie is widened to SameSite=None.
func TestSameOriginWriteTrustsOnlyThisServicesOwnPage(t *testing.T) {
	const publicURL = "https://service.example"

	for name, tc := range map[string]struct {
		publicURL    string
		secFetchSite string
		origin       string
		referer      string
		want         bool
	}{
		// Fetch Metadata, which a page cannot forge.
		"this service's own page":       {secFetchSite: "same-origin", want: true},
		"a typed URL with no initiator": {secFetchSite: "none", want: true},
		"a page on another site":        {secFetchSite: "cross-site", want: false},
		"a sibling subdomain":           {secFetchSite: "same-site", want: false},
		"another site claiming our own": {secFetchSite: "cross-site", origin: publicURL, want: false},

		// No Fetch Metadata: Origin decides.
		"no metadata, our own origin":   {origin: publicURL, want: true},
		"no metadata, our origin cased": {origin: "https://SERVICE.example", want: true},
		"no metadata, another origin":   {origin: "https://evil.example", want: false},
		"no metadata, another scheme":   {origin: "http://service.example", want: false},
		"no metadata, another port":     {origin: "https://service.example:8443", want: false},

		// A public_url may validly be written with the port its scheme
		// implies, a trailing path, an uppercase or internationalized
		// host, or an IPv6 literal in any of its spellings. A browser
		// emits exactly one of those forms, so both sides are reduced to
		// it before they are compared - which a string comparison of
		// scheme and host did not do, and the fallback then refused the
		// service's own page with 403.
		"public_url with the default port":    {publicURL: "https://service.example:443/ui", origin: publicURL, want: true},
		"http public_url with its own port":   {publicURL: "http://service.example:80", origin: "http://service.example", want: true},
		"public_url with a path":              {publicURL: "https://service.example/ui/", origin: publicURL, want: true},
		"public_url with an uppercase host":   {publicURL: "https://SERVICE.example", origin: publicURL, want: true},
		"an internationalized public_url":     {publicURL: "https://münchen.example", origin: "https://xn--mnchen-3ya.example", want: true},
		"an IPv6 public_url written long":     {publicURL: "https://[2001:0DB8:0:0:0:0:0:1]", origin: "https://[2001:db8::1]", want: true},
		"a non-default port still has to fit": {publicURL: "https://service.example:8443", origin: publicURL, want: false},

		// A same-origin GET fetch sends no Origin, and a browser sends no
		// Fetch Metadata at all to a plain-HTTP origin. Referer is then
		// the only thing the request carries, and refusing on its own
		// page's GET is what broke issuance on an HTTP deployment.
		"no metadata, a GET from our own page":     {publicURL: "http://service.example", referer: "http://service.example/authorization/consent?id=7", want: true},
		"no metadata, a GET from another page":     {publicURL: "http://service.example", referer: "http://evil.example/page", want: false},
		"an https GET fetch from our own page":     {referer: publicURL + "/ui/consent", want: true},
		"a Referer that cannot be canonicalised":   {referer: "not a URL", want: false},
		"Origin answers it even if Referer agrees": {origin: "https://evil.example", referer: publicURL + "/ui", want: false},

		// None of the three establishes anything, so it establishes nothing.
		"no browser headers at all": {want: false},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
			if tc.secFetchSite != "" {
				c.Request.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			if tc.origin != "" {
				c.Request.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				c.Request.Header.Set("Referer", tc.referer)
			}
			configured := tc.publicURL
			if configured == "" {
				configured = publicURL
			}
			assert.Equal(t, tc.want, SameOriginWrite(c, configured))
		})
	}

	// With no public URL configured there is nothing to compare an Origin
	// against, so only Fetch Metadata can answer.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Request.Header.Set("Origin", publicURL)
	assert.False(t, SameOriginWrite(c, ""))

	// And an origin that cannot be canonicalised is not compared as if it
	// had been.
	c, _ = gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Request.Header.Set("Origin", "not an origin")
	assert.False(t, SameOriginWrite(c, publicURL))
}
