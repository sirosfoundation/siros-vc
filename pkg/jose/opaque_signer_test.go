package jose

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"

	gojose "github.com/go-jose/go-jose/v4"
)

// fakeSigner is a pki.Signer whose behaviour each test bends: the point
// is what this adapter does with a signer that misbehaves in a way the
// pki.Signer contract permits.
type fakeSigner struct {
	key      *ecdsa.PrivateKey
	alg      string
	kid      string
	der      bool   // return ASN.1 DER, which pki.Signer allows
	raw      []byte // returned verbatim, whatever the payload
	noPublic bool
	failWith error
	gotCtx   context.Context
}

func (f *fakeSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	f.gotCtx = ctx
	if f.failWith != nil {
		return nil, f.failWith
	}
	if f.raw != nil {
		return f.raw, nil
	}
	sum := sha256.Sum256(data)
	if f.der {
		return ecdsa.SignASN1(rand.Reader, f.key, sum[:])
	}
	r, s, err := ecdsa.Sign(rand.Reader, f.key, sum[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

func (f *fakeSigner) Algorithm() string { return f.alg }
func (f *fakeSigner) KeyID() string     { return f.kid }
func (f *fakeSigner) PublicKey() any {
	if f.noPublic {
		return nil
	}
	return &f.key.PublicKey
}

func newFake(t *testing.T) *fakeSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSigner{key: k, alg: "ES256", kid: "kid-1"}
}

// TestADEREncodedSignatureIsNormalisedForJWS is the bug this adapter has
// to prevent. pki.Signer only says ECDSA implementations SHOULD return
// IEEE P1363; the ones returning ASN.1 DER are normally fixed downstream
// in MakeJWT, a path an opaque signer never takes. Unfixed, the JWS
// verifies nowhere.
func TestADEREncodedSignatureIsNormalisedForJWS(t *testing.T) {
	f := newFake(t)
	f.der = true

	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := o.SignPayload([]byte("payload"), gojose.ES256)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want 64 (IEEE P1363 R||S for P-256)", len(sig))
	}
	// And it must still be the right signature, not merely the right length.
	sum := sha256.Sum256([]byte("payload"))
	r, s := new(ecdsaInt).fromBytes(sig[:32]), new(ecdsaInt).fromBytes(sig[32:])
	if !ecdsa.Verify(&f.key.PublicKey, sum[:], r.v, s.v) {
		t.Error("the normalised signature does not verify; R||S was mangled")
	}
}

// TestASignatureAlreadyInJWSFormIsUntouched: the normaliser must not
// "fix" something that was never broken.
func TestASignatureAlreadyInJWSFormIsUntouched(t *testing.T) {
	f := newFake(t)
	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := o.SignPayload([]byte("payload"), gojose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want 64", len(sig))
	}
	sum := sha256.Sum256([]byte("payload"))
	r, s := new(ecdsaInt).fromBytes(sig[:32]), new(ecdsaInt).fromBytes(sig[32:])
	if !ecdsa.Verify(&f.key.PublicKey, sum[:], r.v, s.v) {
		t.Error("a P1363 signature was altered on the way through")
	}
}

// TestSigningIsNotTiedToARequestContext: a record is written because
// something already happened. If the signature rode the request context,
// the records lost would be exactly those written while a system is
// under stress - cancellations, timeouts, shedding load.
func TestSigningIsNotTiedToARequestContext(t *testing.T) {
	f := newFake(t)
	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.SignPayload([]byte("p"), gojose.ES256); err != nil {
		t.Fatal(err)
	}
	if f.gotCtx == nil {
		t.Fatal("no context reached the signer")
	}
	if err := f.gotCtx.Err(); err != nil {
		t.Errorf("the signer was handed an already-cancelled context: %v", err)
	}
	select {
	case <-f.gotCtx.Done():
		t.Error("the signer was handed a cancellable context; a cancelled request would drop the record")
	default:
	}
}

// TestAnUnknownAlgorithmIsRefusedRatherThanGuessed. pki's own
// getHashForAlgorithm falls back to SHA-256 for anything it does not
// know; doing that here would sign with an algorithm the deployment did
// not ask for and report success.
func TestAnUnknownAlgorithmIsRefusedRatherThanGuessed(t *testing.T) {
	for _, alg := range []string{"", "EdDSA", "ES256K", "none", "HS256", "RS128"} {
		f := newFake(t)
		f.alg = alg
		if _, err := NewOpaqueSigner(f); err == nil {
			t.Errorf("algorithm %q was accepted; it must be refused, not guessed", alg)
		}
	}
	for _, alg := range []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"} {
		f := newFake(t)
		f.alg = alg
		if _, err := NewOpaqueSigner(f); err != nil {
			t.Errorf("algorithm %q must be supported: %v", alg, err)
		}
	}
}

// TestSigningWithTheWrongAlgorithmIsRefused: go-jose asks for a specific
// algorithm, and a key that answers with a different one produces a JWS
// whose header lies about its own signature.
func TestSigningWithTheWrongAlgorithmIsRefused(t *testing.T) {
	f := newFake(t)
	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.SignPayload([]byte("p"), gojose.ES384); err == nil {
		t.Error("signing ES256 under an ES384 request must be refused")
	}
}

// TestAKeyWithNoPublicHalfIsRefused: nothing it signed could ever be
// verified, which for an audit record is the whole purpose.
func TestAKeyWithNoPublicHalfIsRefused(t *testing.T) {
	f := newFake(t)
	f.noPublic = true
	_, err := NewOpaqueSigner(f)
	if err == nil {
		t.Fatal("a signer with no public key must be refused")
	}
	if !strings.Contains(err.Error(), "public key") {
		t.Errorf("the error should name the missing public key, got: %v", err)
	}
}

func TestNoSignerIsRefused(t *testing.T) {
	if _, err := NewOpaqueSigner(nil); err == nil {
		t.Fatal("a nil signer must be refused")
	}
}

// TestTheKeyIDAndAlgorithmReachTheJWK: a verifier resolving by kid has
// to find the key the service thinks it is signing with.
func TestTheKeyIDAndAlgorithmReachTheJWK(t *testing.T) {
	f := newFake(t)
	f.kid = "audit-key-7"
	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}
	jwk := o.Public()
	if jwk.KeyID != "audit-key-7" {
		t.Errorf("kid = %q, want audit-key-7", jwk.KeyID)
	}
	if jwk.Algorithm != "ES256" {
		t.Errorf("alg = %q, want ES256", jwk.Algorithm)
	}
	if got := o.Algs(); len(got) != 1 || got[0] != gojose.ES256 {
		t.Errorf("Algs() = %v, want [ES256]", got)
	}
}

// TestASigningFailureIsReported rather than returning empty bytes that
// would be base64'd into a JWS as a valid-looking signature.
func TestASigningFailureIsReported(t *testing.T) {
	f := newFake(t)
	f.failWith = errTest
	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := o.SignPayload([]byte("p"), gojose.ES256)
	if err == nil {
		t.Fatal("a signing failure must be reported")
	}
	if sig != nil {
		t.Errorf("no bytes may come back from a failed signature, got %d", len(sig))
	}
}

// equalLengthDER builds a P-256 key and a signature that is valid for
// msg under it and whose ASN.1 DER encoding is exactly 64 bytes - the
// same length as the IEEE P1363 form, which is what makes length an
// unsafe way to tell the two apart.
//
// Constructed rather than searched for. A DER SEQUENCE of two INTEGERs
// costs six bytes of tag and length, so 64 bytes needs the two integers
// to total 58, which a real signing key produces about once in 4e13
// signatures. ECDSA lets the key be solved for instead: fix the nonce k,
// take r = x(kG) mod n as it falls, choose s of whatever length is left
// over, and the private key that makes (r, s) verify is
// d = (s*k - h) / r mod n.
func equalLengthDER(t *testing.T, msg []byte) (*ecdsa.PrivateKey, []byte, *big.Int, *big.Int) {
	t.Helper()
	curve := elliptic.P256()
	n := curve.Params().N
	sum := sha256.Sum256(msg)
	h := new(big.Int).SetBytes(sum[:])

	k := big.NewInt(1)
	kx, _ := curve.ScalarBaseMult(k.Bytes()) //nolint:staticcheck // the test needs the scalar itself
	r := new(big.Int).Mod(kx, n)

	rLen := len(r.Bytes())
	if r.Bytes()[0] >= 0x80 {
		rLen++ // DER pads a leading one bit with 0x00
	}
	sLen := 58 - rLen
	if sLen < 1 || sLen > 32 {
		t.Fatalf("no room for s: r takes %d of the 58 bytes", rLen)
	}
	sb := make([]byte, sLen)
	sb[0] = 0x01 // high bit clear, so DER adds no pad
	for i := 1; i < sLen; i++ {
		sb[i] = byte(i*7 + 3)
	}
	sig := new(big.Int).SetBytes(sb)

	d := new(big.Int).Mul(sig, k)
	d.Sub(d, h)
	d.Mul(d, new(big.Int).ModInverse(r, n))
	d.Mod(d, n)

	qx, qy := curve.ScalarBaseMult(d.Bytes()) //nolint:staticcheck // matches the construction above
	key := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: qx, Y: qy}, D: d}

	if !ecdsa.Verify(&key.PublicKey, sum[:], r, sig) {
		t.Fatal("the constructed signature does not verify; the construction is wrong")
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, sig})
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 64 {
		t.Fatalf("the constructed DER is %d bytes, want 64", len(der))
	}
	return key, der, r, sig
}

// TestADERSignatureOfJWSLengthIsNotMistakenForP1363.
//
// The adapter used to read any 64-byte ES256 signature as P1363 without
// checking. A valid DER signature is sometimes exactly that length, and
// the bytes then ride into the JWS unconverted: a record that reports
// success and cannot be verified by anyone. Under fail_closed the
// issuance proceeds on the strength of it, which is the one outcome
// fail_closed exists to prevent.
func TestADERSignatureOfJWSLengthIsNotMistakenForP1363(t *testing.T) {
	msg := []byte("a credential issuance record")
	key, der, r, s := equalLengthDER(t, msg)

	f := &fakeSigner{key: key, alg: "ES256", kid: "k", raw: der}
	o, err := NewOpaqueSigner(f)
	if err != nil {
		t.Fatal(err)
	}

	got, err := o.SignPayload(msg, gojose.ES256)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if len(got) != 64 {
		t.Fatalf("signature is %d bytes, want 64", len(got))
	}

	want := make([]byte, 64)
	r.FillBytes(want[:32])
	s.FillBytes(want[32:])
	if !bytes.Equal(got, want) {
		t.Errorf("signature = %x, want the P1363 form %x", got, want)
	}

	// What it must not be: the DER bytes passed through because they
	// happened to be the right length.
	if bytes.Equal(got, der) {
		t.Error("the DER signature was returned unconverted; length decided the encoding")
	}

	// And the shortcut this adapter no longer takes, still present in
	// the path MakeJWT uses. Named here so that if ensureJWSSignature is
	// ever fixed, this is the test that says so.
	shortcut, err := ensureJWSSignature(der, "ES256")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shortcut, der) {
		t.Log("ensureJWSSignature no longer assumes length; see siros-vc issue for MakeJWT")
	}

	sum := sha256.Sum256(msg)
	if !ecdsa.Verify(&key.PublicKey, sum[:],
		new(big.Int).SetBytes(got[:32]), new(big.Int).SetBytes(got[32:])) {
		t.Error("the returned signature does not verify as P1363")
	}
}
