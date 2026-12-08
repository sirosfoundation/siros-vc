package statusserviceclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allocateServer answers /allocate with a fixed body, so a test can state
// exactly what the status service returned.
func allocateServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/token") {
			_, _ = w.Write([]byte(`{"access_token":"t","token_type":"Bearer","expires_in":3600}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

// An allocate response with no index, or a null one, must fail.
//
// Decoded into a uint64 both are 0, which is an ordinary slot: the entry
// would be built for index 0 of the returned list, a slot belonging to
// some other credential. This issuance would claim it and every later
// status update would rewrite that credential's status. Only presence
// tells the malformed response from a genuine allocation of slot 0.
func TestAllocateRefusesAResponseWithNoIndex(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	for name, body := range map[string]string{
		"no index at all": `{"list_url":"https://s.example/lists/a","exp":"` + exp + `"}`,
		"a null index":    `{"list_url":"https://s.example/lists/a","index":null,"exp":"` + exp + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := allocateServer(t, body)
			c := fastPoolClient(t, server.URL, 0, time.Second)

			_, err := c.allocateOnce(t.Context())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "no index")
		})
	}

	// An explicit 0 is a real allocation and must still be accepted:
	// refusing it would make the first slot of every list unusable.
	t.Run("an explicit index 0", func(t *testing.T) {
		server := allocateServer(t, `{"list_url":"https://s.example/lists/a","index":0,"exp":"`+exp+`"}`)
		c := fastPoolClient(t, server.URL, 0, time.Second)

		entry, err := c.allocateOnce(t.Context())
		require.NoError(t, err)
		assert.Equal(t, uint64(0), entry.Index)
		assert.Equal(t, "a", entry.ListID)
	})
}

// A list_url that will not parse must not carry its own text out in the
// error.
//
// url.Parse returns a *url.Error holding the WHOLE input, userinfo
// included, and this error is wrapped into refill and allocation logs
// where the caller has already redacted the same URL - so returning it
// intact puts the password back into the line the redaction was for.
func TestAListURLThatWillNotParseDoesNotCarryItsCredentialsOut(t *testing.T) {
	const secret = "hunter2"
	_, err := ListIDFromURL("https://user:" + secret + "@status.example/lists/%zz")
	require.Error(t, err)

	assert.NotContains(t, err.Error(), secret, "the password must not survive into the error")
	assert.NotContains(t, err.Error(), "status.example", "nor the rest of the URL")
	assert.Contains(t, err.Error(), "invalid URL escape", "the reason is what the caller needs")
}

// A 401 for a token that has already been replaced must not throw away the
// replacement.
//
// The 401 says the token THIS request sent is no longer good. A slow
// request and a fast refresh is all it takes for a fresher token to be in
// the cache by the time it arrives, and clearing unconditionally discards
// that one too - sending every caller back to the AS and spending the
// retry budget on authentication nobody needed.
func TestALate401DoesNotDiscardAFresherToken(t *testing.T) {
	c := &Client{}

	c.token, c.tokenExp = "token-b", time.Now().Add(time.Hour)
	c.discardToken("token-a")
	assert.Equal(t, "token-b", c.token, "a 401 for a token nobody holds any more must change nothing")

	c.discardToken("token-b")
	assert.Empty(t, c.token, "a 401 for the token still cached must clear it")
}

// A base URL is appended to by string concatenation, so anything that
// swallows the suffix has to be refused - a bare trailing "#" included.
//
// "https://as.example/v1#" leaves Fragment and RawFragment both empty, so
// the two parsed-field tests pass it. Appending "/token" then produces
// "https://as.example/v1#/token": a request for "/v1", with the path this
// client meant to call sitting in a fragment the server never sees.
func TestABaseURLWithABareFragmentDelimiterIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"a bare trailing delimiter": "https://as.example/v1#",
		"an ordinary fragment":      "https://as.example/v1#section",
	} {
		t.Run(name, func(t *testing.T) {
			err := requireHTTPEndpoint("AS URL", raw)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "fragment")
		})
	}

	// And a URL with no fragment at all still passes, so the check has
	// not simply refused everything.
	assert.NoError(t, requireHTTPEndpoint("AS URL", "https://as.example/v1"))
}
