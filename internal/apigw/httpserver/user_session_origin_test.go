package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The /user endpoints act on the browser's own session cookie, and
// /user/lookup records the holder's consent while doing it. With
// api_server.session_cookie.same_site widened to "none" - which driving
// this flow from another site's page is the reason to do - any page could
// make the browser send that cookie: a form POST is a simple request, so
// nothing is preflighted and CORS never sees it, and a cross-site
// subresource GET is not preflighted either.
func TestAUserEndpointIsOnlyReachableFromThisGatewaysOwnPage(t *testing.T) {
	for name, tc := range map[string]struct {
		secFetchSite string
		origin       string
		want         int
	}{
		"the gateway's own page":        {secFetchSite: "same-origin", want: http.StatusOK},
		"a typed URL with no initiator": {secFetchSite: "none", want: http.StatusOK},
		"no metadata, our own origin":   {origin: "https://apigw.example", want: http.StatusOK},
		// public_url may be written with the port its scheme implies; the
		// browser never sends it.
		"no metadata, our origin without its default port": {origin: "https://apigw.example", want: http.StatusOK},

		"a page on another site":          {secFetchSite: "cross-site", want: http.StatusForbidden},
		"a sibling subdomain":             {secFetchSite: "same-site", want: http.StatusForbidden},
		"another origin with no metadata": {origin: "https://evil.example", want: http.StatusForbidden},
		"neither header":                  {want: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			api := &lookupAPI{}
			s, engine, rg := newSessionTestEngine(t, api)
			s.cfg.APIGW.PublicURL = "https://apigw.example:443/"
			rg.Use(seedSession(map[string]any{
				"scope":         "pid",
				"request_uri":   "urn:ietf:params:oauth:request_uri:abc",
				"auth_provider": model.AuthProviderOpenID4VP,
				"response_code": "response-code-1",
			}))
			rgUser := rg.Group("/user")
			rgUser.Use(s.ownPageOnly())
			s.httpHelpers.Server.RegEndpoint(context.Background(), rgUser, http.MethodGet,
				"/lookup", http.StatusOK, s.endpointUserLookup)

			req := httptest.NewRequest(http.MethodGet, "/user/lookup", nil)
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, req)

			require.Equal(t, tc.want, w.Code, "body: %s", w.Body.String())
			if tc.want == http.StatusOK {
				assert.NotNil(t, api.got, "the endpoint must have run")
				return
			}
			assert.Nil(t, api.got, "a refused request must not reach the endpoint, so it records no consent")
		})
	}
}
