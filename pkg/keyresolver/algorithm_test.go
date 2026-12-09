package keyresolver

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

func mustEd25519(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	return pub
}

func mustEd448(t *testing.T) ed448.PublicKey {
	t.Helper()
	pub, _, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed448: %v", err)
	}
	return pub
}

func mustECDSA(t *testing.T, c elliptic.Curve) *ecdsa.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	return &priv.PublicKey
}

// Every name must fix a curve. If AlgorithmOf ever returned "EdDSA"
// for an Ed25519 key, an accepted set containing it would admit Ed448
// too, and neither could be deprecated without the other.
func TestEachAlgorithmNameFixesACurve(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  any
		want KeyAlgorithm
	}{
		{"Ed25519", mustEd25519(t), AlgEd25519},
		{"Ed448", mustEd448(t), AlgEd448},
		{"P-256", mustECDSA(t, elliptic.P256()), AlgES256},
		{"P-384", mustECDSA(t, elliptic.P384()), AlgES384},
		{"P-521", mustECDSA(t, elliptic.P521()), AlgES512},
	} {
		got, err := AlgorithmOf(tc.key)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
		if got == "EdDSA" || got == "ECDSA" {
			t.Errorf("%s: %q names a family, not a curve", tc.name, got)
		}
	}
}

// The two Edwards curves must never collapse onto one name, which is
// the whole reason this package does not speak of "EdDSA".
func TestEd25519AndEd448AreDistinguishable(t *testing.T) {
	a, err := AlgorithmOf(mustEd25519(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := AlgorithmOf(mustEd448(t))
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("both resolved to %s, so neither can be deprecated alone", a)
	}
}

// Accepting Ed448 must not quietly accept Ed25519, and the reverse.
// This is the backdoor the generalisation could have opened.
func TestAcceptingOneEdwardsCurveDoesNotAcceptTheOther(t *testing.T) {
	ed25519Key, ed448Key := mustEd25519(t), mustEd448(t)

	if err := CheckAccepted(ed25519Key, []KeyAlgorithm{AlgEd448}); err == nil {
		t.Error("an Ed25519 key was accepted where only Ed448 is")
	}
	if err := CheckAccepted(ed448Key, []KeyAlgorithm{AlgEd25519}); err == nil {
		t.Error("an Ed448 key was accepted where only Ed25519 is")
	}
	if err := CheckAccepted(ed25519Key, []KeyAlgorithm{AlgEd25519}); err != nil {
		t.Errorf("Ed25519 must still be accepted where it is named: %v", err)
	}
	if err := CheckAccepted(ed448Key, []KeyAlgorithm{AlgEd448}); err != nil {
		t.Errorf("Ed448 must be accepted where it is named: %v", err)
	}
}

// Deprecating P-256 and Ed25519 together must be expressible, and
// must actually bite, while leaving the rest working.
func TestDeprecatingEd25519AndP256TogetherIsEnforceable(t *testing.T) {
	after := []KeyAlgorithm{AlgEd448, AlgES384, AlgES512}

	for _, tc := range []struct {
		name    string
		key     any
		refused bool
	}{
		{"Ed25519", mustEd25519(t), true},
		{"P-256", mustECDSA(t, elliptic.P256()), true},
		{"Ed448", mustEd448(t), false},
		{"P-384", mustECDSA(t, elliptic.P384()), false},
		{"P-521", mustECDSA(t, elliptic.P521()), false},
	} {
		err := CheckAccepted(tc.key, after)
		if tc.refused && err == nil {
			t.Errorf("%s must be refused once deprecated", tc.name)
		}
		if !tc.refused && err != nil {
			t.Errorf("%s must keep working: %v", tc.name, err)
		}
	}
}

// An empty set accepts nothing. A caller that forgot to say what it
// verifies with must not be handed everything.
func TestAnEmptyAcceptedSetAcceptsNothing(t *testing.T) {
	for _, accept := range [][]KeyAlgorithm{nil, {}} {
		if err := CheckAccepted(mustEd25519(t), accept); err == nil {
			t.Error("an empty accepted set admitted a key")
		}
	}
}

// A key whose algorithm cannot be named is refused, not passed
// through: "cannot compare" must mean no.
func TestAnUnnameableKeyIsRefusedNotPassedThrough(t *testing.T) {
	every := []KeyAlgorithm{AlgEd25519, AlgEd448, AlgES256, AlgES384, AlgES512}

	for _, tc := range []struct {
		name string
		key  any
	}{
		{"nil", nil},
		{"a string", "not a key"},
		{"an ECDSA key with no curve", &ecdsa.PublicKey{}},
		{"a truncated Ed25519 key", ed25519.PublicKey(make([]byte, 16))},
		{"an uninitialised Ed448 key", ed448.PublicKey{}},
	} {
		if err := CheckAccepted(tc.key, every); err == nil {
			t.Errorf("%s was accepted against a set naming every algorithm", tc.name)
		}
	}
}

// The error has to name the setting, or an operator cannot act on it.
func TestTheErrorNamesBothSides(t *testing.T) {
	err := CheckAccepted(mustEd448(t), []KeyAlgorithm{AlgEd25519})
	if err == nil {
		t.Fatal("expected a refusal")
	}
	for _, want := range []string{"Ed448", "Ed25519"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not mention %s: %v", want, err)
		}
	}
}
