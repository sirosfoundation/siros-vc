package statusserviceclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sirosfoundation/siros-vc/pkg/jose"
	"github.com/sirosfoundation/siros-vc/pkg/pki"
)

// buildAssertion builds a fresh RFC 7523 client assertion for one token
// request: `iss` and `sub` both equal issuerID, `aud` is the token
// endpoint's exact URL, and the assertion's own signing key is embedded as
// a `jwk` header (RFC 7515 §4.1.3) - that embedded key is the entire proof
// of possession the status service's AS checks (see
// siros-status-service's internal/clientassertion.Verify), so nothing needs
// pre-registering.
//
// This mirrors siros-status-service's own reference client
// (tools/loadtest/identity.go) exactly, since it must match what that
// service's AS verifies: same claim set, same short lifetime, same ES256 +
// embedded-jwk-header construction.
//
// It signs through pki.Signer rather than a raw key, so the signing key can
// live in an HSM: the assertion is proof of possession, and possession is
// demonstrated by producing the signature, not by holding the bytes.
func buildAssertion(ctx context.Context, issuerID string, signer pki.Signer, audience string, gate chan struct{}) (string, error) {
	jwkMap, err := assertionJWK(signer.PublicKey())
	if err != nil {
		return "", err
	}

	now := time.Now()
	claims := jwt.MapClaims{
		"iss": issuerID,
		"sub": issuerID,
		"aud": []string{audience},
		"iat": now.Unix(),
		"exp": now.Add(assertionLifetime).Unix(),
	}

	// jose.MakeJWT, not a direct SignedString: it is how everything else in
	// this repository signs a JWT, it takes a pki.Signer rather than raw key
	// material - so a PKCS#11 key works, the private half never having to
	// leave the device - and it converts an ASN.1 DER ECDSA signature to the
	// JWS P1363 form for backends that return DER. alg and kid come from the
	// signer.
	signed, err := signWithin(ctx, gate, func() (string, error) {
		return jose.MakeJWT(ctx, jwt.MapClaims{"jwk": jwkMap}, claims, signer)
	})
	if err != nil {
		return "", fmt.Errorf("sign client assertion: %w", err)
	}
	return signed, nil
}

// signWithin runs sign with the deadline ctx carries, whatever the signer
// does with it.
//
// pki.Signer takes a context and the PKCS#11 backend ignores it: its Sign
// is a blocking call into the module. A stalled HSM therefore held an
// empty-pool Take or a SetStatus past TakeFallbackTimeout, and held Close
// open behind the refill worker's token fetch - the two bounds this
// package promises, neither of which it could keep.
//
// The goroutine outlives the call when that happens, and ends by itself
// when the device answers; its result is dropped. That is the cost of
// bounding a call the backend will not bound, and one goroutine per
// stalled signature is a better answer than a client that cannot be
// closed.
//
// gate is what keeps that abandoned goroutine from being joined by the
// next one. The supported PKCS#11 backend signs on a single session with
// no locking of its own, so two overlapping SignInit/Sign pairs can
// collide on it and leave neither able to finish - and a caller giving up
// is precisely when the next one starts. The gate is taken by the
// goroutine, not by the caller, and held until the backend returns; a
// goroutine whose caller has already gone gives up its place rather than
// queueing behind a signature nobody is waiting for. A nil gate does not
// serialise, which is only for a test that has no client.
func signWithin(ctx context.Context, gate chan struct{}, sign func() (string, error)) (string, error) {
	type signature struct {
		signed string
		err    error
	}
	done := make(chan signature, 1)
	go func() {
		if gate != nil {
			select {
			case gate <- struct{}{}:
				defer func() { <-gate }()
			case <-ctx.Done():
				// The caller has given up and nothing is waiting for
				// this, so it must not take a turn on the device.
				return
			}
		}
		signed, err := sign()
		done <- signature{signed: signed, err: err}
	}()
	select {
	case s := <-done:
		return s.signed, s.err
	case <-ctx.Done():
		return "", fmt.Errorf("the signer did not answer within this call's deadline: %w", ctx.Err())
	}
}

// assertionJWK renders the signer's public key for the assertion's
// `jwk` header.
//
// The key type is not pinned to ECDSA: an issuer reusing an Ed25519
// or ML-DSA signing key would otherwise be refused here even where
// the service accepts it. What IS still refused is a key this cannot
// render, rather than one rendered into a header a verifier would
// read as something else.
func assertionJWK(publicKey any) (map[string]any, error) {
	// ML-DSA first: go-jose has no AKP, and would marshal it as an
	// unknown key type rather than failing.
	if key, ok := publicKey.(*mldsa.PublicKey); ok {
		return jose.AKPJWK(key)
	}

	switch publicKey.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey, *rsa.PublicKey:
	default:
		return nil, fmt.Errorf("client assertion signer holds a %T public key, which has no JWK form here", publicKey)
	}

	raw, err := (&josev4.JSONWebKey{Key: publicKey}).MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("marshal client assertion jwk: %w", err)
	}
	var jwkMap map[string]any
	if err := json.Unmarshal(raw, &jwkMap); err != nil {
		return nil, fmt.Errorf("unmarshal client assertion jwk: %w", err)
	}
	return jwkMap, nil
}
