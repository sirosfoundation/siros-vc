package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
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

		// The helpers the old rule lived behind agree with it, and so
		// does the hash the signing path will actually use.
		assert.Equal(t, "RS256", getRSASigningMethod(bits).Alg(), "RSA-%d", bits)
		assert.Equal(t, DefaultRSAHash, getHashForAlgorithm(method.Alg()), "RSA-%d", bits)
	}
}

// TestConfiguredAlgorithmNamesAnRSAKey covers the replacement for the
// guess: a deployment that wants a wider hash says so.
func TestConfiguredAlgorithmNamesAnRSAKey(t *testing.T) {
	pub := rsaKeyOfBits(t, 2048)
	for _, alg := range []string{"RS256", "RS384", "RS512"} {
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

// TestPSSIsRefusedBecauseThisPackageCannotProduceIt.
//
// An RSA key can carry PS* in principle, so the name looks reasonable in a
// config file. This package cannot sign one: pkcs1v15DigestInfo refuses a
// PSS option, rsaMechanism only ever returns CKM_RSA_PKCS, and
// getHashForAlgorithm has no PS entry, so a PS384 signer would have hashed
// SHA-256 and then failed at the HSM. Refuse it where the deployment can
// read the reason.
func TestPSSIsRefusedBecauseThisPackageCannotProduceIt(t *testing.T) {
	pub := rsaKeyOfBits(t, 2048)
	for _, alg := range []string{"PS256", "PS384", "PS512"} {
		t.Run(alg, func(t *testing.T) {
			_, err := SigningMethodForKey(pub, alg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), alg)
			assert.Contains(t, err.Error(), "PSS",
				"the refusal must name what is missing, not call the algorithm unknown")
		})
	}
}

// TestEveryConfigurableAlgorithmHasAHash guards the drift that let PS*
// through in the first place: it was listed as configurable while
// algorithmHashMap had no entry for it, so getHashForAlgorithm fell back
// to SHA-256 and a PS384 signer would have hashed SHA-256 under a PS384
// JWK. The two tables have to name the same algorithms.
func TestEveryConfigurableAlgorithmHasAHash(t *testing.T) {
	for alg := range signingMethodByName {
		_, ok := algorithmHashMap[alg]
		assert.True(t, ok, "%s is configurable but has no hash", alg)
	}
	for alg := range algorithmHashMap {
		_, ok := signingMethodByName[alg]
		assert.True(t, ok, "%s has a hash but cannot be configured", alg)
	}
}

// TestKeyWithNoNaturalAlgorithmIsRefused covers the keys that have no JWS
// algorithm at all, for which SigningMethodForKey must refuse before it
// ever looks at the configured name.
//
// The refusal has to come from the key, not from the name: a key this
// package cannot sign with is a misconfiguration whatever algorithm is
// written beside it, and reporting the name as the problem would send a
// deployer to change the one part that was fine.
func TestKeyWithNoNaturalAlgorithmIsRefused(t *testing.T) {
	ed25519Key, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keys := map[string]crypto.PublicKey{
		"an Ed25519 key":             ed25519Key,
		"an ECDSA key with no curve": &ecdsa.PublicKey{},
		"a P-224 key":                &ecdsa.PublicKey{Curve: elliptic.P224()},
	}

	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			// With no algorithm configured, so nothing but the key can be
			// at fault.
			_, err := SigningMethodForKey(key, "")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "pki:")

			// And with one configured, the same refusal: the key is
			// reached first.
			_, err = SigningMethodForKey(key, "ES256")
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "was configured",
				"the key has no algorithm at all, so the configured name is not the problem to report")
		})
	}
}

// TestP224HasNoJWSAlgorithm pins the refusal rather than a guess.
//
// P-224 is a real curve with no JWS algorithm assigned to it. Deriving one
// from the bit size - the habit this change removed for RSA - would here
// produce ES256 for a 224-bit key, and a signature no verifier accepts.
func TestP224HasNoJWSAlgorithm(t *testing.T) {
	_, err := SigningMethodForKey(&ecdsa.PublicKey{Curve: elliptic.P224()}, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "P-224")
	assert.Contains(t, err.Error(), "no JWS algorithm")
}

// TestConfiguredECAlgorithmMayConfirmTheCurve is the branch that accepts:
// a name matching what the curve already fixed is redundant, not wrong,
// and a deployment that spells out ES384 beside a P-384 key should not be
// refused for agreeing.
func TestConfiguredECAlgorithmMayConfirmTheCurve(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		alg   string
	}{
		{elliptic.P256(), "ES256"},
		{elliptic.P384(), "ES384"},
		{elliptic.P521(), "ES512"},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			method, err := SigningMethodForKey(&key.PublicKey, tc.alg)
			require.NoError(t, err)
			assert.Equal(t, tc.alg, method.Alg())
		})
	}
}

// TestFileKeyHonoursAConfiguredAlgorithm is the half of algorithm agility
// a file-backed deployment needs.
//
// When the modulus stopped choosing the hash, a 3072-bit file key stopped
// signing RS384 - correctly, since the size never meant that. But
// PKCS11Config.Algorithm reaches HSM keys only, so those deployments had
// no way to ask for it back and would silently drop to RS256.
// KeyConfig.Algorithm is the source-independent setting.
func TestFileKeyHonoursAConfiguredAlgorithm(t *testing.T) {
	// 3072 bits: the size that used to imply RS384 by itself. Nothing
	// about the key decides it now, so each case must come from config.
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.pem")
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	loader := NewKeyLoader()

	t.Run("unset means the key's natural choice", func(t *testing.T) {
		km, err := loader.LoadKeyMaterial(&KeyConfig{PrivateKeyPath: keyPath})
		require.NoError(t, err)
		assert.Equal(t, "RS256", km.SigningMethod.Alg(),
			"the modulus does not name a hash, so 3072 bits is not RS384")
	})

	for _, alg := range []string{"RS256", "RS384", "RS512"} {
		t.Run("configured "+alg, func(t *testing.T) {
			km, err := loader.LoadKeyMaterial(&KeyConfig{
				PrivateKeyPath: keyPath,
				Algorithm:      alg,
			})
			require.NoError(t, err)
			assert.Equal(t, alg, km.SigningMethod.Alg(),
				"a file key takes the configured algorithm, as an HSM key does")
		})
	}

	// And refuses one it cannot produce, rather than falling back: a
	// deployment that asked for ES384 and got RS256 would sign everything
	// with the wrong algorithm and never hear about it.
	t.Run("an algorithm this key cannot produce", func(t *testing.T) {
		_, err := loader.LoadKeyMaterial(&KeyConfig{
			PrivateKeyPath: keyPath,
			Algorithm:      "ES384",
		})
		require.Error(t, err)
	})
}
