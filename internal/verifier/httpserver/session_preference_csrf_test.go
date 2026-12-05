package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SUNET/vc/internal/verifier/apiv1"
	"github.com/SUNET/vc/pkg/helpers"
	"github.com/SUNET/vc/pkg/httphelpers"
	"github.com/SUNET/vc/pkg/logger"
	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/trace"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSessionPreferenceEngine serves /verification/session-preference from a
// recording API, with a session store that already holds a session id - the
// ambient credential the fallback reads, and the thing a cross-site post
// must not be able to spend.
func newSessionPreferenceEngine(t *testing.T) (*gin.Engine, *sessionPreferenceAPI) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	log, err := logger.New("test", "", false)
	require.NoError(t, err)
	ctx := context.Background()
	tracer, err := trace.NewForTesting(ctx, "test", log)
	require.NoError(t, err)

	cfg := &model.Cfg{
		Common:   &model.Common{},
		Verifier: &model.Verifier{PublicURL: "https://verifier.example"},
	}
	helperClient, err := httphelpers.New(ctx, tracer, cfg, log)
	require.NoError(t, err)

	api := &sessionPreferenceAPI{}
	s := &Service{cfg: cfg, log: log.New("httpserver"), tracer: tracer, httpHelpers: helperClient, apiv1: api}

	engine := gin.New()
	store := cookie.NewStore([]byte("12345678901234567890123456789012"), []byte("1234567890123456"))
	engine.Use(sessions.Sessions("user_session", store))
	engine.Use(func(c *gin.Context) {
		// Every request arrives carrying a live session, as a victim's
		// browser would.
		session := sessions.Default(c)
		session.Set("session_id", "victim-session")
		_ = session.Save()
		c.Next()
	})
	engine.POST("/verification/session-preference", func(c *gin.Context) {
		response, err := s.endpointSessionPreference(ctx, c)
		if err != nil {
			status := http.StatusInternalServerError
			var details *helpers.Error
			if errors.As(err, &details) && details.HTTPStatus > 0 {
				status = details.HTTPStatus
			}
			c.JSON(status, gin.H{"error": err.Error()})
			return
		}
		if response != nil {
			c.JSON(http.StatusOK, response)
		}
	})
	return engine, api
}

// sameOriginWrite is what stands between a cookie-backed write and a page
// on another origin, once the session cookie is widened to SameSite=None.
func TestSameOriginWriteTrustsOnlyThisVerifiersOwnPage(t *testing.T) {
	const publicURL = "https://verifier.example"

	for name, tc := range map[string]struct {
		secFetchSite string
		origin       string
		want         bool
	}{
		// Fetch Metadata, which a page cannot forge.
		"the verifier's own page":       {secFetchSite: "same-origin", want: true},
		"a typed URL with no initiator": {secFetchSite: "none", want: true},
		"a page on another site":        {secFetchSite: "cross-site", want: false},
		"a sibling subdomain":           {secFetchSite: "same-site", want: false},
		"another site claiming our own": {secFetchSite: "cross-site", origin: publicURL, want: false},

		// No Fetch Metadata: Origin decides.
		"no metadata, our own origin":   {origin: publicURL, want: true},
		"no metadata, our origin cased": {origin: "https://VERIFIER.example", want: true},
		"no metadata, another origin":   {origin: "https://evil.example", want: false},
		"no metadata, another scheme":   {origin: "http://verifier.example", want: false},
		"no metadata, another port":     {origin: "https://verifier.example:8443", want: false},

		// Neither header establishes anything, so it establishes nothing.
		"neither header": {want: false},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/verification/session-preference", strings.NewReader(""))
			if tc.secFetchSite != "" {
				c.Request.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			if tc.origin != "" {
				c.Request.Header.Set("Origin", tc.origin)
			}

			assert.Equal(t, tc.want, sameOriginWrite(c, publicURL))
		})
	}

	// With no public_url configured there is nothing to compare an Origin
	// against, so only Fetch Metadata can answer.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Request.Header.Set("Origin", publicURL)
	assert.False(t, sameOriginWrite(c, ""))
}

// A cross-site form post must not have a session preference applied from
// the victim's cookie.
//
// That is the whole CSRF: the fallback takes its subject from an ambient
// credential the browser attaches by itself, a form post is a simple
// request so no preflight stands in the way, and SameSite - which would
// normally stop it - is exactly what a deployment embedding this flow
// turns off.
func TestACrossSiteFormPostCannotSetAPreferenceFromTheCookie(t *testing.T) {
	engine, api := newSessionPreferenceEngine(t)

	// The form field names are the Go FIELD names, not the json ones: the
	// request struct carries no `form` tags, so gin's form binding falls
	// back to the field name. That is the shape an attacker's form would
	// take, so it is the shape this test uses.
	post := func(headers map[string]string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/verification/session-preference", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	t.Run("a hostile page's form post is refused", func(t *testing.T) {
		api.seen = nil
		w := post(map[string]string{"Sec-Fetch-Site": "cross-site"}, "WalletFollowsRedirect=true")

		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Nil(t, api.seen, "no preference may be applied for a request that named no session")
	})

	t.Run("so is one with no origin signal at all", func(t *testing.T) {
		api.seen = nil
		w := post(nil, "WalletFollowsRedirect=true")

		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Nil(t, api.seen)
	})

	t.Run("the verifier's own page still reaches the fallback", func(t *testing.T) {
		api.seen = nil
		w := post(map[string]string{"Sec-Fetch-Site": "same-origin"}, "WalletFollowsRedirect=true")

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NotNil(t, api.seen)
	})

	t.Run("and a request that names its own session needs no fallback", func(t *testing.T) {
		api.seen = nil
		w := post(map[string]string{"Sec-Fetch-Site": "cross-site"}, "SessionID=s-1&WalletFollowsRedirect=true")

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NotNil(t, api.seen)
		assert.Equal(t, "s-1", api.seen.SessionID)
	})
}

type sessionPreferenceAPI struct {
	unimplementedApiv1
	seen *apiv1.UpdateSessionPreferenceRequest
}

func (a *sessionPreferenceAPI) UpdateSessionPreference(_ context.Context, req *apiv1.UpdateSessionPreferenceRequest) (*apiv1.UpdateSessionPreferenceResponse, error) {
	a.seen = req
	return &apiv1.UpdateSessionPreferenceResponse{}, nil
}
