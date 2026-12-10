package keyresolver

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/multiformats/go-multibase"
	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

// didKeyFor builds a did:key for raw bytes under a multicodec prefix.
func didKeyFor(t *testing.T, b1, b2 byte, raw []byte) string {
	t.Helper()
	enc, err := multibase.Encode(multibase.Base58BTC, append([]byte{b1, b2}, raw...))
	if err != nil {
		t.Fatalf("multibase: %v", err)
	}
	return "did:key:" + enc
}

func didJwkFor(t *testing.T, jwk map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return "did:jwk:" + base64.RawURLEncoding.EncodeToString(raw)
}

// An Ed448 key survives did:key and did:jwk unchanged.
func TestEd448RoundTripsThroughDidKeyAndDidJwk(t *testing.T) {
	pub, _, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := &LocalResolver{}

	got, err := l.ResolveEd448(didKeyFor(t, multicodecEd448Byte1, multicodecEd448Byte2, pub.Bytes()))
	if err != nil {
		t.Fatalf("did:key: %v", err)
	}
	if !got.Equal(pub) {
		t.Error("did:key returned a different key")
	}

	jwk, err := pub.JWK()
	if err != nil {
		t.Fatal(err)
	}
	got, err = l.ResolveEd448(didJwkFor(t, jwk))
	if err != nil {
		t.Fatalf("did:jwk: %v", err)
	}
	if !got.Equal(pub) {
		t.Error("did:jwk returned a different key")
	}
}

// An Ed25519 did:key must NOT decode as Ed448. The multicodec is the
// only thing separating them on the wire.
func TestAnEd25519DidKeyIsNotReadAsEd448(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := &LocalResolver{}
	if _, err := l.ResolveEd448(didKeyFor(t, multicodecEd25519Byte1, multicodecEd25519Byte2, pub)); err == nil {
		t.Fatal("an Ed25519 did:key decoded as Ed448")
	}
}

// And the JWK path must hold the same line: crv decides, not kty.
func TestAnEd25519JwkIsNotReadAsEd448(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := &LocalResolver{}
	vm := didJwkFor(t, map[string]any{
		"kty": "OKP", "crv": "Ed25519",
		"x": base64.RawURLEncoding.EncodeToString(pub),
	})
	if _, err := l.ResolveEd448(vm); err == nil {
		t.Fatal("an Ed25519 JWK decoded as Ed448")
	}
}

// ResolveAccepting resolves what it is told to and nothing else.
func TestResolveAcceptingHonoursTheAcceptedSet(t *testing.T) {
	edPub, _, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed448VM := didKeyFor(t, multicodecEd448Byte1, multicodecEd448Byte2, edPub.Bytes())

	ed25519Pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed25519VM := didKeyFor(t, multicodecEd25519Byte1, multicodecEd25519Byte2, ed25519Pub)

	l := &LocalResolver{}

	if _, err := l.ResolveAccepting(ed448VM, []KeyAlgorithm{AlgEd448}); err != nil {
		t.Errorf("Ed448 where Ed448 is accepted: %v", err)
	}
	if _, err := l.ResolveAccepting(ed448VM, []KeyAlgorithm{AlgEd25519}); err == nil {
		t.Error("an Ed448 method resolved where only Ed25519 is accepted")
	}
	if _, err := l.ResolveAccepting(ed25519VM, []KeyAlgorithm{AlgEd448}); err == nil {
		t.Error("an Ed25519 method resolved where only Ed448 is accepted")
	}
	if _, err := l.ResolveAccepting(ed25519VM, []KeyAlgorithm{AlgEd25519, AlgEd448}); err != nil {
		t.Errorf("a set naming both must resolve either: %v", err)
	}
	for _, accept := range [][]KeyAlgorithm{nil, {}} {
		if _, err := l.ResolveAccepting(ed448VM, accept); err == nil {
			t.Error("an empty accepted set resolved a key")
		}
	}
}

// Naming ES256 must not accept a P-384 key just because one branch
// resolves every ECDSA curve.
func TestResolveAcceptingRefusesAnECDSACurveItDidNotName(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm := didKeyFor(t, multicodecP384Byte1, multicodecP384Byte2,
		elliptic.MarshalCompressed(elliptic.P384(), priv.X, priv.Y))

	l := &LocalResolver{}
	if _, err := l.ResolveAccepting(vm, []KeyAlgorithm{AlgES256}); err == nil {
		t.Fatal("a P-384 key resolved where only ES256 is accepted")
	}
	if _, err := l.ResolveAccepting(vm, []KeyAlgorithm{AlgES384}); err != nil {
		t.Fatalf("P-384 where ES384 is accepted: %v", err)
	}
}

// ResolveEd25519 keeps behaving exactly as before: generalising must
// not change what the existing call sites accept.
func TestResolveEd25519IsUnchangedByTheGeneralisation(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := &LocalResolver{}

	got, err := l.ResolveEd25519(didKeyFor(t, multicodecEd25519Byte1, multicodecEd25519Byte2, pub))
	if err != nil {
		t.Fatalf("Ed25519 did:key: %v", err)
	}
	if !got.Equal(pub) {
		t.Error("a different key came back")
	}

	ed448Pub, _, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.ResolveEd25519(didKeyFor(t, multicodecEd448Byte1, multicodecEd448Byte2, ed448Pub.Bytes())); err == nil {
		t.Error("ResolveEd25519 returned a key for an Ed448 method")
	}
}

// The two tests above are caught by the LENGTH check before the
// multicodec or crv is ever read, so on their own they do not pin
// those guards at all. These pin them, by presenting material that is
// exactly Ed448-sized but labelled as something else - the only shape
// in which a label check is what stands between the two.

func TestMaterialOfEd448LengthIsStillRefusedUnderAnotherMulticodec(t *testing.T) {
	pub, _, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l := &LocalResolver{}

	// x448-pub (0x1204 -> varint 0x84 0x24) and ed25519-pub, each
	// carrying 57 bytes: the length is right, the label is not.
	for _, tc := range []struct {
		name   string
		b1, b2 byte
	}{
		{"x448-pub", 0x84, 0x24},
		{"ed25519-pub", multicodecEd25519Byte1, multicodecEd25519Byte2},
		{"p256-pub", multicodecP256Byte1, multicodecP256Byte2},
	} {
		vm := didKeyFor(t, tc.b1, tc.b2, pub.Bytes())
		if _, err := l.ResolveEd448(vm); err == nil {
			t.Errorf("%d Ed448-sized bytes labelled %s were read as Ed448", ed448.PublicKeySize, tc.name)
		}
	}

	// The same bytes under the right label must still resolve, so the
	// cases above fail on the label and nothing else.
	if _, err := l.ResolveEd448(didKeyFor(t, multicodecEd448Byte1, multicodecEd448Byte2, pub.Bytes())); err != nil {
		t.Fatalf("the same bytes under ed448-pub must resolve: %v", err)
	}
}

func TestEd448SizedJwkMaterialIsStillRefusedUnderAnotherCrv(t *testing.T) {
	pub, _, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub.Bytes())
	l := &LocalResolver{}

	for _, crv := range []string{"Ed25519", "X448", "X25519", ""} {
		vm := didJwkFor(t, map[string]any{"kty": "OKP", "crv": crv, "x": x})
		if _, err := l.ResolveEd448(vm); err == nil {
			t.Errorf("Ed448-sized x under crv %q was read as Ed448", crv)
		}
	}

	// And kty must be checked too, not inferred from a correct crv.
	for _, kty := range []string{"EC", "RSA", "oct", ""} {
		vm := didJwkFor(t, map[string]any{"kty": kty, "crv": "Ed448", "x": x})
		if _, err := l.ResolveEd448(vm); err == nil {
			t.Errorf("Ed448-sized x under kty %q was read as Ed448", kty)
		}
	}

	if _, err := l.ResolveEd448(didJwkFor(t, map[string]any{"kty": "OKP", "crv": "Ed448", "x": x})); err != nil {
		t.Fatalf("the same x under OKP/Ed448 must resolve: %v", err)
	}
}
