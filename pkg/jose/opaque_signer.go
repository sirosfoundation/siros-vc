package jose

import (
	"context"
	"fmt"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/sirosfoundation/siros-vc/pkg/pki"
)

// jwsAlgorithms is every algorithm a pki.Signer may report that this
// adapter can carry into go-jose.
//
// Deliberately a closed set with no default. An algorithm that is not
// here is a configuration this code does not understand, and guessing
// one - SHA-256, say, because it is the common case - would sign the
// audit record with something other than what the deployment asked for
// and still call it a success.
var jwsAlgorithms = map[string]gojose.SignatureAlgorithm{
	"RS256": gojose.RS256,
	"RS384": gojose.RS384,
	"RS512": gojose.RS512,
	"ES256": gojose.ES256,
	"ES384": gojose.ES384,
	"ES512": gojose.ES512,
}

// opaqueSigner presents a pki.Signer to go-jose as a key whose private
// half is out of reach.
//
// This is how an HSM signs JOSE here. The alternative - wrapping the
// token in crypto.Signer - does not work: go-jose only accepts concrete
// key types and refuses anything else at construction with "unsupported
// key type, format, curve, or RSA modulus size", because it cannot get
// at the private scalar. jose.OpaqueSigner is the interface for exactly
// that case: go-jose hands over the payload and takes back a signature.
type opaqueSigner struct {
	inner pki.Signer
	alg   gojose.SignatureAlgorithm
	jwk   *gojose.JSONWebKey
}

// NewOpaqueSigner adapts a pki.Signer for use as a go-jose signing key.
//
// The signer's own algorithm and key ID are carried through, so a
// verifier resolving keys by kid finds the same key the service believes
// it is signing with.
func NewOpaqueSigner(s pki.Signer) (gojose.OpaqueSigner, error) {
	if s == nil {
		return nil, fmt.Errorf("a signer is required")
	}
	alg, ok := jwsAlgorithms[s.Algorithm()]
	if !ok {
		return nil, fmt.Errorf("the signer reports algorithm %q, which is not a JWS signature algorithm this build can use", s.Algorithm())
	}
	pub := s.PublicKey()
	if pub == nil {
		return nil, fmt.Errorf("the signer has no public key, so nothing it signs could be verified")
	}
	return &opaqueSigner{
		inner: s,
		alg:   alg,
		jwk: &gojose.JSONWebKey{
			Key:       pub,
			KeyID:     s.KeyID(),
			Algorithm: s.Algorithm(),
			Use:       "sig",
		},
	}, nil
}

// Public returns the verification key.
func (o *opaqueSigner) Public() *gojose.JSONWebKey { return o.jwk }

// Algs reports the one algorithm this key signs with.
func (o *opaqueSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{o.alg}
}

// SignPayload signs the JWS signing input.
//
// Two things are worth being explicit about.
//
// The context is Background, not a request's. A record is written
// because something already happened; if the client has gone away, or
// its deadline passed, that is not a reason to leave the event
// unrecorded. Tying the signature to the request context would drop
// exactly the records written while a system is under stress.
//
// The signature is normalised before it goes back. pki.Signer only says
// ECDSA implementations SHOULD return IEEE P1363, and the ones that
// return ASN.1 DER are usually fixed downstream in MakeJWT - a path an
// opaque signer never takes. Left alone, a DER signature would ride into
// a JWS that no verifier accepts, and the failure would show up at
// verification time, far from here.
func (o *opaqueSigner) SignPayload(payload []byte, alg gojose.SignatureAlgorithm) ([]byte, error) {
	if alg != o.alg {
		return nil, fmt.Errorf("asked to sign with %s but this key signs with %s", alg, o.alg)
	}
	sig, err := o.inner.Sign(context.Background(), payload)
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	normalised, err := ensureJWSSignature(sig, o.inner.Algorithm())
	if err != nil {
		return nil, fmt.Errorf("the signer returned a signature JWS cannot carry: %w", err)
	}
	return normalised, nil
}
