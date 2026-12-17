package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signerConfigWithKeyMaterial builds a SignerConfig around key material
// that is already loaded, consuming the sync.Once so Sign uses exactly
// this material instead of reading a key off disk.
func signerConfigWithKeyMaterial(t *testing.T, km *KeyMaterial) *SignerConfig {
	t.Helper()
	sc := &SignerConfig{keyMaterial: km}
	sc.once.Do(func() {})
	return sc
}

// TestSignUsesTheConfiguredAlgorithmsHash.
//
// GetJWK advertises SigningMethod.Alg(), so Sign has to hash with that
// algorithm's hash. It used to read the hash off the key instead, which
// agreed only as long as the algorithm was itself derived from the key.
// Once a deployment could configure RS512 the two parted: the JWK said
// RS512 and the signature was SHA-256, which every relying party rejects.
func TestSignUsesTheConfiguredAlgorithmsHash(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for _, tc := range []struct {
		alg  string
		hash crypto.Hash
	}{
		{"RS256", crypto.SHA256},
		{"RS384", crypto.SHA384},
		{"RS512", crypto.SHA512},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			method, err := SigningMethodForKey(&key.PublicKey, tc.alg)
			require.NoError(t, err)
			require.Equal(t, tc.alg, method.Alg())

			sc := signerConfigWithKeyMaterial(t, &KeyMaterial{
				PrivateKey:    key,
				SigningMethod: method,
			})

			data := []byte("the bytes a relying party will verify")
			signature, err := sc.Sign(data)
			require.NoError(t, err)

			// Verified under the advertised algorithm's hash, not merely
			// under whatever hash Sign happened to choose: a signature
			// made with SHA-256 does not verify under SHA-512.
			digest := tc.hash.New()
			_, err = digest.Write(data)
			require.NoError(t, err)
			require.NoError(t,
				rsa.VerifyPKCS1v15(&key.PublicKey, tc.hash, digest.Sum(nil), signature),
				"a %s JWK must be matched by a %s signature", tc.alg, tc.hash)
		})
	}
}

// TestSignRefusesKeyMaterialWithNoAlgorithm fails closed: with no
// algorithm there is nothing to take the hash from, and guessing one is
// what this change removes.
func TestSignRefusesKeyMaterialWithNoAlgorithm(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	sc := signerConfigWithKeyMaterial(t, &KeyMaterial{PrivateKey: key})
	_, err = sc.Sign([]byte("data"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signing method")
}
