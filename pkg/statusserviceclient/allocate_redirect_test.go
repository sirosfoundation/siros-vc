package statusserviceclient

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestAllocateDoesNotFollowARedirectUnderAPermissiveClient: a caller may
// hand this package an *http.Client with a redirect policy of its own, and
// Config.HTTPClient says such a policy is left exactly as it was found.
// Allocation is the one request that cannot live with that.
//
// POST /allocate reserves an index before the service answers. If the
// client follows a redirect, the original POST has already been answered by
// the time the redirect target is dialled - so a name that will not resolve
// or a connection that will not open, at the TARGET, arrives as the very
// *net.DNSError or *net.OpError{Op: "dial"} that
// allocateDispatchIsRetryable reads as "the request was never seen". Each
// retry then reserves another index that nothing will ever reference.
//
// The fake here answers every allocate with a 307 to a dead address, which
// is the cheapest way to produce exactly that error shape. One attempt is
// the whole assertion: with the redirect followed, the dial failure is
// read as retryable and the attempt count runs to the fallback timeout's
// worth of reservations.
func TestAllocateDoesNotFollowARedirectUnderAPermissiveClient(t *testing.T) {
	fake := newFakeStatusService(t)

	// A port with nothing on it: dialling it fails the way a redirect to
	// a service that has gone away would.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dead := "http://" + listener.Addr().String() + "/allocate"
	if err := listener.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var allocateCalls atomic.Int32
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allocateCalls.Add(1)
		w.Header().Set("Location", dead)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	cfg := fastConfig(fake, testKey(t))
	cfg.IngestionURL = redirector.URL
	cfg.PoolSize = 1
	cfg.LowWaterMark = 1
	// The case the package documents as the caller's own: an explicit,
	// permissive CheckRedirect, which New leaves alone for every request
	// but this one.
	cfg.HTTPClient = &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return nil },
	}

	c, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Close first, and count afterwards: the background refill allocates
	// against the same server, so leaving it running makes the count a
	// race with a goroutine on a 50ms tick. Close waits for it to finish.
	// Take does not need it - with an empty pool it falls back to a
	// synchronous allocation, which is the path under test.
	c.Close()

	before := allocateCalls.Load()
	if _, err := c.Take(context.Background()); err == nil {
		t.Fatal("Take must fail when the allocate endpoint answers with a redirect")
	}

	if got := allocateCalls.Load() - before; got != 1 {
		t.Fatalf("Take made %d allocate attempts against a redirecting endpoint, want exactly 1 - "+
			"a followed redirect turns the target's dial failure into a retryable one, and every retry reserves and strands another index", got)
	}
}
