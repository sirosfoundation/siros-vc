package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"math/big"
	"testing"
)

// rsaOfBits builds a public key of a given modulus size without paying for
// key generation: AlgorithmForPublicKey reads only N.BitLen().
func rsaOfBits(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
}

func TestAlgorithmForPublicKeyNamesTheAlgorithm(t *testing.T) {
	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("generating an ML-DSA-44 key: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  any
		want string
	}{
		{"RSA-2048 signs with RS256", rsaOfBits(2048), "RS256"},
		{"RSA-3072 signs with RS384", rsaOfBits(3072), "RS384"},
		{"RSA-4096 signs with RS512", rsaOfBits(4096), "RS512"},
		{"one bit under 3072 stays RS256", rsaOfBits(3071), "RS256"},
		{"one bit under 4096 stays RS384", rsaOfBits(4095), "RS384"},
		{"P-256 signs with ES256", &ecdsa.PublicKey{Curve: elliptic.P256()}, "ES256"},
		{"P-384 signs with ES384", &ecdsa.PublicKey{Curve: elliptic.P384()}, "ES384"},
		{"P-521 signs with ES512", &ecdsa.PublicKey{Curve: elliptic.P521()}, "ES512"},
		{"Ed25519 signs with EdDSA", ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), "EdDSA"},
		{"ML-DSA-44 names its parameter set", mldsa44.PublicKey(), AlgMLDSA44},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AlgorithmForPublicKey(tc.key)
			if err != nil {
				t.Fatalf("AlgorithmForPublicKey: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAlgorithmForPublicKeyRefusesWhatItCannotName(t *testing.T) {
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
			got, err := AlgorithmForPublicKey(tc.key)
			if err == nil {
				t.Fatalf("got %q and no error, want a refusal", got)
			}
			if got != "" {
				t.Errorf("a refusal returned the algorithm %q; it must name none", got)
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
					t.Fatalf("AlgorithmForPublicKey panicked: %v", r)
				}
			}()
			if got, err := AlgorithmForPublicKey(tc.key); err == nil {
				t.Fatalf("got %q and no error, want a refusal", got)
			}
		})
	}
}
