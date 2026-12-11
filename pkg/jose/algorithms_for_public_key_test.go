package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"math/big"
	"slices"
	"testing"
)

// rsaOfBits builds a public key of a given modulus size without paying for
// key generation: AlgorithmsForPublicKey reads only N.BitLen().
func rsaOfBits(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
}

// A curve, an Ed25519 key and an ML-DSA parameter set each fix one
// algorithm and admit no other.
func TestAlgorithmsForPublicKeyNamesTheOneAlgorithmAKeyTypeFixes(t *testing.T) {
	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating an ML-DSA-44 key: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  any
		want string
	}{
		{"P-256 signs with ES256", &ecdsa.PublicKey{Curve: elliptic.P256()}, "ES256"},
		{"P-384 signs with ES384", &ecdsa.PublicKey{Curve: elliptic.P384()}, "ES384"},
		{"P-521 signs with ES512", &ecdsa.PublicKey{Curve: elliptic.P521()}, "ES512"},
		{"Ed25519 signs with EdDSA", ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), "EdDSA"},
		{"ML-DSA-44 names its parameter set", mldsa44.PublicKey(), AlgMLDSA44},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AlgorithmsForPublicKey(tc.key)
			if err != nil {
				t.Fatalf("AlgorithmsForPublicKey: %v", err)
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("got %v, want exactly [%q]", got, tc.want)
			}
		})
	}
}

// RFC 7518 section 3.1 registers six algorithms against the one RSA key
// type, and nothing there ties the hash to the modulus. Reading RS512 off
// a 4096-bit key invented a constraint the specification does not make,
// and rejected a 2048-bit signer explicitly configured for RS512.
func TestAnRSAKeySignsEveryRSAAlgorithmWhateverItsSize(t *testing.T) {
	want := []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
	for _, bits := range []int{2048, 3071, 3072, 4095, 4096, 8192} {
		got, err := AlgorithmsForPublicKey(rsaOfBits(bits))
		if err != nil {
			t.Fatalf("%d-bit key: %v", bits, err)
		}
		for _, alg := range want {
			if !slices.Contains(got, alg) {
				t.Errorf("a %d-bit RSA key was not credited with %s; got %v", bits, alg, got)
			}
		}
		if len(got) != len(want) {
			t.Errorf("a %d-bit RSA key got %v, want exactly %v", bits, got, want)
		}
	}
}

// The caller must not be able to narrow the next caller's answer.
func TestTheRSAAlgorithmListIsNotSharedWithCallers(t *testing.T) {
	first, err := AlgorithmsForPublicKey(rsaOfBits(2048))
	if err != nil {
		t.Fatalf("AlgorithmsForPublicKey: %v", err)
	}
	first[0] = "tampered"
	second, err := AlgorithmsForPublicKey(rsaOfBits(2048))
	if err != nil {
		t.Fatalf("AlgorithmsForPublicKey: %v", err)
	}
	if second[0] != "RS256" {
		t.Errorf("a caller's edit reached the next caller: got %v", second)
	}
}

// The one size rule RFC 7518 does make, in sections 3.3 and 3.5: "A key of
// size 2048 bits or larger MUST be used". It is a floor, below which no
// RSA JOSE algorithm may be used at all - not a selector between them.
func TestAnRSAKeyUnder2048BitsIsRefused(t *testing.T) {
	for _, bits := range []int{512, 1024, 2047} {
		got, err := AlgorithmsForPublicKey(rsaOfBits(bits))
		if err == nil {
			t.Errorf("a %d-bit RSA key was credited with %v; RFC 7518 requires 2048 or larger", bits, got)
		}
		if got != nil {
			t.Errorf("a refusal returned %v; it must name none", got)
		}
	}
}

func TestAlgorithmsForPublicKeyRefusesWhatItCannotName(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  any
	}{
		{"no key at all", nil},
		{"an ECDSA key naming no curve", &ecdsa.PublicKey{}},
		{"an ECDSA key on a curve JOSE does not name", &ecdsa.PublicKey{Curve: elliptic.P224()}},
		{"an Ed25519 key of the wrong length", ed25519.PublicKey(make([]byte, ed25519.PublicKeySize-1))},
		{"a key type this does not handle", struct{ notAKey bool }{}},
		{"a symmetric key", []byte("not an asymmetric key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AlgorithmsForPublicKey(tc.key)
			if err == nil {
				t.Fatalf("got %v and no error, want a refusal", got)
			}
			if got != nil {
				t.Errorf("a refusal returned %v; it must name none", got)
			}
		})
	}
}

// A typed nil pointer reaches its own type's case, not `case nil`, so each
// pointer case has to guard before it dereferences. All three of these
// panicked before the guards went in.
func TestATypedNilPublicKeyIsRefusedNotDereferenced(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  any
	}{
		{"typed nil *rsa.PublicKey", (*rsa.PublicKey)(nil)},
		{"an RSA key carrying no modulus", &rsa.PublicKey{}},
		{"typed nil *ecdsa.PublicKey", (*ecdsa.PublicKey)(nil)},
		{"typed nil *mldsa.PublicKey", (*mldsa.PublicKey)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("AlgorithmsForPublicKey panicked: %v", r)
				}
			}()
			if got, err := AlgorithmsForPublicKey(tc.key); err == nil {
				t.Fatalf("got %v and no error, want a refusal", got)
			}
		})
	}
}
