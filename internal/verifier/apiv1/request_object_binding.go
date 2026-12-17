package apiv1

import (
	"fmt"

	"github.com/sirosfoundation/siros-vc/pkg/cache"
)

// requestObjectBinding returns the two values a presentation for this
// session has to answer: the Client Identifier the request object
// advertised, and the challenge it carried.
//
// Both are read from the session as they were stored when the request was
// built. Neither is AuthorizationContext.ClientID or .Nonce, and that is
// the point. On the OIDC path those hold the relying party's client_id
// and the OIDC nonce - values the wallet never saw, kept for issuing the
// ID token and checking redirect_uri. Binding a presentation to them
// refuses every wallet that did exactly what OpenID4VP asked of it (#120):
//
//	audience mismatch: expected my-rp, got x509_hash:<...>
//
// It cannot be fixed by configuration either. Under client_id_scheme
// "x509_hash" the identifier is a hash of the one access certificate,
// while a deployment may have many OIDC clients, so no assignment of
// client ids makes the two equal for more than one of them.
//
// Read from the session rather than recomputed, for two reasons.
//
// The challenge first, because it is the security-critical one.
// AuthorizationContext.Nonce on the OIDC path is the caller's own nonce
// parameter. Falling back to it would let a caller open a session quoting
// a nonce from a presentation it captured, never fetch the request
// object, and replay that presentation against the session it just made -
// the audience would match, because it is the same verifier. So an
// unfetched request object has no challenge and binding refuses, which is
// right: a session whose wallet was never given a request object has no
// presentation to check.
//
// The identifier second: deriving it from the certificate loaded now
// would refuse a correct presentation whenever the certificate rotates
// between request and response, or the response reaches a replica part
// way through a rollout. What the wallet was told is a fact about this
// session, so the session is where it is kept.
//
// Fixed at the read site, with the advertised values stored alongside:
// AuthorizationContext.ClientID is legitimately the RP's client_id for
// the OIDC machinery that follows, so it keeps that meaning.
func (c *Client) requestObjectBinding(authCtx *cache.AuthorizationContext) (clientID, nonce string, err error) {
	if authCtx == nil {
		return "", "", fmt.Errorf("no session to bind the presentation against")
	}

	if authCtx.RequestObjectClientID == "" {
		return "", "", fmt.Errorf("this session has no record of the client id it advertised, so a presentation cannot be bound to it")
	}

	// Fail closed. An empty expected nonce is not "no opinion": the
	// validator skips the check entirely when it is empty, so returning
	// one here would silently drop the presentation's freshness check
	// rather than refuse the session.
	if authCtx.RequestObjectNonce == "" {
		return "", "", fmt.Errorf("this session carries no request-object challenge to bind the presentation against")
	}

	return authCtx.RequestObjectClientID, authCtx.RequestObjectNonce, nil
}
