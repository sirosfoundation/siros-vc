package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rsaKeyOfBits(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return &key.PublicKey
}

// TestRSASigningMethodDoesNotFollowKeySize is the defect this change
// removes, and the reason it mattered.
//
// No specification ties the hash to the modulus: RFC 7518 section 3.3
// pairs RS256/384/512 with the hash alone. 3072 and 4096 are the two sizes
// that used to return RS384 and RS512, so a deployment that grew its HSM
// key silently renamed its algorithm and was refused by every relying
// party configured for RS256.
func TestRSASigningMethodDoesNotFollowKeySize(t *testing.T) {
	for _, bits := range []int{2048, 3072, 4096} {
		pub := rsaKeyOfBits(t, bits)

		method, err := SigningMethodForKey(pub, "")
		require.NoError(t, err)
		assert.Equal(t, "RS256", method.Alg(), "RSA-%d", bits)

		// The two helpers the old rule lived behind agree with it.
		assert.Equal(t, "RS256", getRSASigningMethod(bits).Alg(), "RSA-%d", bits)
		assert.Equal(t, DefaultRSAHash, getHashAlgorithmForKey(pub), "RSA-%d", bits)
	}
}

// TestConfiguredAlgorithmNamesAnRSAKey covers the replacement for the
// guess: a deployment that wants a wider hash, or PSS, says so.
func TestConfiguredAlgorithmNamesAnRSAKey(t *testing.T) {
	pub := rsaKeyOfBits(t, 2048)
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		t.Run(alg, func(t *testing.T) {
			method, err := SigningMethodForKey(pub, alg)
			require.NoError(t, err)
			assert.Equal(t, alg, method.Alg())
		})
	}
}

// TestConfiguredAlgorithmRefusesWhatTheKeyCannotDo keeps a misconfiguration
// at the deployment rather than letting it surface as a signature the
// relying party rejects.
func TestConfiguredAlgorithmRefusesWhatTheKeyCannotDo(t *testing.T) {
	rsaPub := rsaKeyOfBits(t, 2048)
	for _, alg := range []string{"ES256", "HS256", "none", "rs256"} {
		t.Run("rsa/"+alg, func(t *testing.T) {
			_, err := SigningMethodForKey(rsaPub, alg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), alg)
		})
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, alg := range []string{"ES384", "RS256"} {
		t.Run("ec/"+alg, func(t *testing.T) {
			_, err := SigningMethodForKey(&ecKey.PublicKey, alg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "ES256",
				"the refusal must say what the key can be")
		})
	}
}

// TestECAlgorithmStillFollowsTheCurve: the curve fixes the algorithm, and
// a configured name may confirm it but never change it.
func TestECAlgorithmStillFollowsTheCurve(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		want  string
	}{
		{elliptic.P256(), "ES256"},
		{elliptic.P384(), "ES384"},
		{elliptic.P521(), "ES512"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			method, err := SigningMethodForKey(&key.PublicKey, "")
			require.NoError(t, err)
			assert.Equal(t, tc.want, method.Alg())

			confirming, err := SigningMethodForKey(&key.PublicKey, tc.want)
			require.NoError(t, err)
			assert.Equal(t, tc.want, confirming.Alg())
		})
	}
}

// TestUnsupportedAlgorithmNameIsRefused covers the name that is not in the
// table at all, as opposed to one that is but does not fit the key.
func TestUnsupportedAlgorithmNameIsRefused(t *testing.T) {
	_, err := SigningMethodForKey(rsaKeyOfBits(t, 2048), "RS1024")
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "RS1024"))
}
