package apiv1

import (
	"fmt"

	"github.com/sirosfoundation/siros-vc/pkg/cache"
)

// requestObjectBinding returns the two values a presentation for this
// session has to answer: the Client Identifier the request object
// advertised, and the challenge it carried.
//
// Neither is AuthorizationContext.ClientID or .Nonce, and that is the
// point. On the OIDC path those hold the relying party's client_id and the
// OIDC nonce - values the wallet never saw, kept for issuing the ID token
// and checking redirect_uri. Binding a presentation to them refuses every
// wallet that did exactly what OpenID4VP asked of it (#120):
//
//	audience mismatch: expected my-rp, got x509_hash:<...>
//
// It cannot be fixed by configuration either. Under client_id_scheme
// "x509_hash" the identifier is a hash of the one access certificate,
// while a deployment may have many OIDC clients, so no assignment of
// client ids makes the two equal for more than one of them.
//
// Fixed at the read site rather than by changing what the session stores:
// AuthorizationContext.ClientID is legitimately the RP's client_id for the
// OIDC machinery that follows, so it keeps that meaning.
func (c *Client) requestObjectBinding(authCtx *cache.AuthorizationContext) (clientID, nonce string, err error) {
	if authCtx == nil {
		return "", "", fmt.Errorf("no session to bind the presentation against")
	}

	// What the request object advertised, built the same way the request
	// object itself builds it - see handler_oidc.go and handler_openid4vp.go,
	// which both pass this into the authorization request.
	clientID, err = c.cfg.Verifier.VerifierClientID(c.pkiSigningCert)
	if err != nil {
		return "", "", fmt.Errorf("cannot determine this verifier's client id to bind the presentation against: %w", err)
	}

	// Which field holds the request object's challenge depends on how the
	// session was started. The OpenID4VP and UI paths mint it as the
	// session's Nonce and have no OIDC nonce to keep apart from it; the
	// OIDC path keeps the RP's nonce in Nonce and the request object's own
	// in RequestObjectNonce.
	nonce = authCtx.RequestObjectNonce
	if nonce == "" {
		nonce = authCtx.Nonce
	}

	// Fail closed. An empty expected nonce is not "no opinion": the
	// validator skips the check entirely when it is empty, so returning one
	// here would silently drop the presentation's freshness check rather
	// than refuse the session.
	if nonce == "" {
		return "", "", fmt.Errorf("this session carries no request-object challenge to bind the presentation against")
	}

	return clientID, nonce, nil
}
