package httpserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/verifier/apiv1"
	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/sirosfoundation/siros-vc/pkg/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/oauth2"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
)

// endpointIndex serves the verifier's own operator page.
//
//	@Summary		Verifier operator page
//	@ID				verifier-index
//	@Description	The HTML page an operator uses to build and send a presentation request. It reads /ui/metadata for the deployment's credentials and preconfigured requests, and posts to /ui/interaction.
//	@Tags			ui
//	@Produce		html
//	@Success		200	{string}	string	"The operator page"
//	@Router			/ [get]
func (s *Service) endpointIndex(ctx context.Context, c *gin.Context) (any, error) {
	_, span := s.tracer.Start(ctx, "httpserver:endpointIndex")
	defer span.End()

	c.HTML(http.StatusOK, "presentation-definition.html", nil)

	return nil, nil
}

// endpointPaymentPage serves the operator test page for EC TS12 payment
// requests. Not found unless verifier.ts12.enable is set: the page and the
// "payment" member of /ui/interaction it drives are one feature.
//
//	@Summary		Payment test page
//	@ID				verifier-payment-page
//	@Description	The operator page for building an EC TS12 payment request. Served only where verifier.ts12.enable is set, the same setting that admits the `payment` member of /ui/interaction.
//	@Tags			ui
//	@Produce		html
//	@Success		200	{string}	string	"The payment page"
//	@Failure		404	{object}	nil		"TS12 payments are not enabled"
//	@Router			/payment [get]
func (s *Service) endpointPaymentPage(ctx context.Context, c *gin.Context) (any, error) {
	_, span := s.tracer.Start(ctx, "httpserver:endpointPaymentPage")
	defer span.End()

	if !s.cfg.Verifier.TS12.Enable {
		c.AbortWithStatus(http.StatusNotFound)
		return nil, nil
	}
	c.HTML(http.StatusOK, "payment.html", s.cfg.Verifier.TS12)
	return nil, nil
}

// endpointUIMetadata serves what the operator page needs to render.
//
//	@Summary		Verifier UI metadata
//	@ID				verifier-ui-metadata
//	@Description	Everything the operator page renders from: the credentials this deployment can request, the preconfigured requests it offers (from verifier.presets and from presentation_requests_dir alike), the wallets it links to, and whether the Digital Credentials API is in use.
//	@Tags			ui
//	@Produce		json
//	@Success		200	{object}	apiv1.UIMetadataReply
//	@Router			/ui/metadata [get]
func (s *Service) endpointUIMetadata(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointUIMetadata")
	defer span.End()

	reply, err := s.apiv1.UIMetadata(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	return reply, nil
}

// endpointUIResult returns the verified credential data for a response_code
// as JSON, so the verifier UI can render it inline (and survive an F5
// reload) instead of navigating away to the HTML callback page.
//
//	@Summary		Verification result
//	@ID				verifier-ui-result
//	@Description	The verified claims for a response_code, so the page can render them without navigating away. The claims are sensitive and the answer is never cached. A spent or expired code answers 404; a backend fault answers 5xx, so the caller keeps the code and can retry.
//	@Tags			ui
//	@Produce		json
//	@Success		200				{object}	apiv1.VerificationCallbackResponse
//	@Failure		404				{object}	map[string]string	"The result is no longer held"
//	@Param			response_code	query		string				true	"The code /ui/completion or the callback returned"
//	@Router			/ui/result [get]
func (s *Service) endpointUIResult(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointUIResult")
	defer span.End()

	// Verified credential claims are sensitive and expire with the server
	// cache; forbid browser and intermediary caching on both success and
	// error paths. Set before any write so the framework's JSON write
	// cannot flush the response ahead of them.
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	request := &apiv1.VerificationCallbackRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		return nil, err
	}

	reply, err := s.apiv1.VerificationCallback(ctx, request)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		// Only a true cache miss is an authoritative "gone" (404); a
		// backend outage must surface as 5xx so the client preserves
		// its stored response_code and can retry on reload.
		if errors.Is(err, cache.ErrNoDocuments) {
			c.JSON(http.StatusNotFound, gin.H{"error": "result not available"})
			return nil, nil
		}
		return nil, err
	}

	return reply, nil
}

// endpointUICompletion lets a reloaded verifier UI recover the
// response_code of a session the wallet already answered. The SSE
// redirect_uri is a one-shot message; without this a reload between
// "wallet shared" and "SSE delivered" would drop the user back on the
// preset menu with the result still cached server-side.
//
//	@Summary		Session completion state
//	@ID				verifier-ui-completion
//	@Description	Whether the wallet has answered, for a page that reloaded and missed the one-shot notification. `status` is `pending`, `complete` with a response_code for /ui/result, or `declined` with the reason the user gave. The session id comes from the query or, failing that, the session cookie.
//	@Tags			ui
//	@Produce		json
//	@Success		200			{object}	map[string]string	"`status`, plus `response_code` when complete or `error` when declined"
//	@Failure		400			{object}	map[string]string	"No session id in the query or the cookie"
//	@Param			session_id	query		string				false	"Falls back to the session cookie"
//	@Router			/ui/completion [get]
func (s *Service) endpointUICompletion(ctx context.Context, c *gin.Context) (any, error) {
	_, span := s.tracer.Start(ctx, "httpserver:endpointUICompletion")
	defer span.End()

	// The response may carry a fresh response_code (bearer key for
	// /ui/result); forbid browser and intermediary caching so a stale
	// "pending" / "complete" cannot replay past the server cache window.
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	sessionID := c.Query("session_id")
	if sessionID == "" {
		if cookieSessionID, ok := sessions.Default(c).Get("session_id").(string); ok {
			sessionID = cookieSessionID
		}
	}
	if sessionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_id required"})
		return nil, nil
	}

	outcome, err := s.apiv1.SessionOutcome(ctx, sessionID)
	if err != nil {
		// A backend error (e.g. transient Mongo outage) must not be
		// collapsed to "pending" - the browser would stop retrying and
		// the completed session would never reconcile. Surface it so
		// the caller sees a retryable 5xx.
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}
	// A refusal is terminal. Reported before the response code, which a
	// declined session does not have: without this the UI reads the
	// missing code as "pending" and polls until the context is evicted,
	// so a user who pressed "no" leaves the relying party waiting for an
	// answer they already gave.
	if outcome.Declined() {
		return gin.H{
			"status":            "declined",
			"error":             outcome.Error,
			"error_description": outcome.ErrorDescription,
		}, nil
	}
	if outcome.ResponseCode == "" {
		c.JSON(http.StatusOK, gin.H{"status": "pending"})
		return nil, nil
	}
	return gin.H{"status": "complete", "response_code": outcome.ResponseCode}, nil
}

// endpointUIResume rebuilds the state of a verifier UI reloaded mid-flow.
// Returns the still-pending QR / request_uri when the wallet has not
// answered yet, or the response_code when it already has, so the user
// stays on their original screen across F5 instead of landing on the
// preset menu with no indication of what was happening.
//
//	@Summary		Resume a reloaded session
//	@ID				verifier-ui-resume
//	@Description	Enough to put a reloaded page back where it was: the pending request and its QR while the wallet has not answered, or the response_code once it has. The session id comes from the query or, failing that, the session cookie.
//	@Tags			ui
//	@Produce		json
//	@Success		200			{object}	apiv1.UIResumeReply
//	@Failure		400			{object}	map[string]string	"No session id in the query or the cookie"
//	@Param			session_id	query		string				false	"Falls back to the session cookie"
//	@Router			/ui/resume [get]
func (s *Service) endpointUIResume(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointUIResume")
	defer span.End()

	// Complete-state replies carry a fresh response_code (same bearer key
	// as /ui/completion); forbid browser and intermediary caching so no
	// stale pending/complete / QR payload can replay past the server cache
	// window.
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")

	sessionID := c.Query("session_id")
	if sessionID == "" {
		if cookieSessionID, ok := sessions.Default(c).Get("session_id").(string); ok {
			sessionID = cookieSessionID
		}
	}
	if sessionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_id required"})
		return nil, nil
	}

	reply, err := s.apiv1.UIResume(ctx, sessionID)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}
	return reply, nil
}

func (s *Service) endpointUIInteraction(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointUIInteraction")

	session := sessions.Default(c)

	request := &apiv1.UIInteractionRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		// A body the client got wrong (a payment amount that is a boolean, a
		// body cut short) answers in the OAuth error shape the page reads.
		if helpers.IsClientJSONError(err) {
			return nil, &oauth2.OAuthError{ErrorCode: apiv1.ErrCodeInvalidRequest, ErrorDescription: "request body is not valid for this endpoint", HTTPStatus: http.StatusBadRequest, Cause: err}
		}
		return nil, err
	}

	// Only the body is a reuse hint. The gin cookie is per-origin and
	// shared across tabs, so a brand-new tab that has no sessionStorage
	// but inherits a sibling's cookie would silently rejoin that
	// sibling's authorization context - two tabs subscribed to the same
	// wallet result, or (on a changed DCQL) the sibling's context
	// replaced by a fresh one. The reuse path must be driven by the
	// tab-scoped channel only; the cookie keeps its original purpose
	// (SSE listener lookup, session-preference compat).
	reply, err := s.apiv1.UIInteraction(ctx, request)
	if err != nil {
		return nil, err
	}

	if cookieSessionID, _ := session.Get("session_id").(string); cookieSessionID != reply.SessionID {
		session.Set("session_id", reply.SessionID)
		if err := session.Save(); err != nil {
			s.log.Error(err, "failed to save session")
		}
	}

	return reply, nil
}

// endpointUINotify handles SSE connections for real-time notifications
//
//	@Summary		Session event stream
//	@ID				verifier-ui-notify
//	@Description	A Server-Sent Events stream carrying this session's progress, so the page need not poll. An id the verifier does not hold is refused rather than opened, and a lookup that FAILS answers 503 rather than 404, so the browser keeps reconnecting instead of giving up on a session that exists. The operation is published as text/event-stream, which is what the stream itself is and the one thing a client must get right; every refusal below is in fact application/json, which swag has no way to state per status here.
//	@Tags			ui
//	@Produce		text/event-stream
//	@Success		200			{string}	string				"The event stream"
//	@Failure		400			{object}	map[string]string	"No session id in the query or the cookie; application/json"
//	@Failure		404			{object}	map[string]string	"The verifier holds no such session; application/json"
//	@Failure		503			{object}	map[string]string	"The session could not be looked up; retry. application/json"
//	@Param			session_id	query		string				false	"Falls back to the session cookie"
//	@Router			/ui/notify [get]
func (s *Service) endpointUINotify(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointUINotify")

	sessionID := resolveNotifySessionID(c)
	if sessionID == "" {
		s.log.Error(nil, "session_id not found in session")
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_id not found"})
		return nil, nil
	}

	// Refuse to open a listener for an id the verifier does not know
	// about. notify.Service.OpenListener would otherwise create a
	// broadcaster entry per request, which an unauthenticated caller
	// can turn into unbounded growth of the process-wide map.
	//
	// A backend lookup failure (anything other than "not found") must
	// surface as a retryable 5xx; collapsing it into 404 would make a
	// transient HA store error look like an unknown session, so the
	// browser would stop reconnecting and permanently miss the
	// completion event.
	active, expiresAt, err := s.apiv1.IsActiveAuthSession(ctx, sessionID)
	if err != nil {
		s.log.Error(err, "endpointUINotify auth session lookup failed", "sessionID", sessionID)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "session lookup unavailable"})
		return nil, nil
	}
	if !active {
		s.log.Debug("endpointUINotify unknown session_id", "sessionID", sessionID)
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown session_id"})
		return nil, nil
	}
	s.log.Debug("notifyEndpoint", "sessionID", sessionID)

	listener := s.notify.OpenListener(sessionID)

	defer func() {
		s.log.Debug("endpointUINotify closing listener", "sessionID", sessionID)
		s.notify.CloseListener(sessionID, listener)
	}()

	// Set SSE headers
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	// gin.Context.Stream only flushes after the callback writes. Our callback
	// blocks waiting for a message, so without this explicit flush the SSE
	// headers never reach the browser and EventSource.onopen never fires,
	// which strands the subscribe-before-check reconciliation triggered on
	// that event.
	c.Writer.Flush()

	// Tell the tab when the session's deadline passes, instead of leaving
	// it on a stream that will never carry anything again.
	//
	// The deadline is enforced on every server-side path that reads it,
	// but none of them is this one: a page that is just waiting for the
	// wallet makes no requests, so once direct-post starts refusing the
	// expired session the tab sat there with a live connection and a QR
	// code nobody could use any more, until somebody reloaded it. A
	// reconnect after the deadline is refused outright by the lookup
	// above, so this event is the only notice an already-open tab gets.
	//
	// A context with no deadline arms nothing: a nil channel blocks
	// forever in the select, which is exactly the old behaviour.
	var expiry <-chan time.Time
	if expiresAt > 0 {
		timer := time.NewTimer(time.Until(time.Unix(expiresAt, 0)))
		defer timer.Stop()
		expiry = timer.C
	}

	c.Stream(func(w io.Writer) bool {
		select {
		case <-expiry:
			s.log.Debug("endpointUINotify session expired", "sessionID", sessionID)
			c.SSEvent("expired", gin.H{"session_id": sessionID})
			return false
		case msg, ok := <-listener:
			// A closed listener (service shutdown or lifecycle reclaim)
			// would otherwise fire this case repeatedly with a nil msg
			// and spin until the client disconnects.
			if !ok {
				s.log.Debug("endpointUINotify listener closed", "sessionID", sessionID)
				return false
			}
			s.log.Debug("endpointUINotify", "msg", msg)
			c.SSEvent("message", msg)
			return true
		case <-c.Request.Context().Done():
			s.log.Debug("endpointUINotify client disconnected", "sessionID", sessionID)
			return false
		}
	})

	return nil, nil
}

// resolveNotifySessionID picks the session_id for /ui/notify. A
// ?session_id= query param wins over the gin cookie session so a reloaded
// tab (or a second tab that remembered its id in sessionStorage) can
// rejoin its own authorization context even after another tab in the same
// origin overwrote the shared cookie.
func resolveNotifySessionID(c *gin.Context) string {
	if id := c.Query("session_id"); id != "" {
		return id
	}
	if cookieSessionID, ok := sessions.Default(c).Get("session_id").(string); ok {
		return cookieSessionID
	}
	return ""
}
