//go:build pkcs11

package pki_test

import (
	"crypto"
	"crypto/rsa"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/pki"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPKCS11SignerHonoursAConfiguredAlgorithm is the feature this change
// adds, measured on a real module rather than on the branch that
// implements it.
//
// RS256, RS384 and RS512 are all legitimate on one RSA key - RFC 7518
// section 3.3 pairs them with the hash alone - so the configured name is
// what decides, and the signer must report the name it was given.
func TestPKCS11SignerHonoursAConfiguredAlgorithm(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	hsm := setupLocalSoftHSM2(t)
	useSoftHSMConf(t, hsm)
	hsm.generateKeyPair(t, "RSA", "rsa-configured-alg")

	for _, alg := range []string{"RS256", "RS384", "RS512"} {
		t.Run(alg, func(t *testing.T) {
			signer, err := pki.NewPKCS11Signer(&pki.PKCS11Config{
				ModulePath: hsm.modulePath,
				SlotID:     hsm.slotID,
				PIN:        hsm.userPIN,
				KeyLabel:   "rsa-configured-alg",
				Algorithm:  alg,
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = signer.Close() })

			assert.Equal(t, alg, signer.Algorithm(),
				"the signer reports the configured algorithm, not one derived from the key")

			// And signs with it. Checking the reported name alone would
			// pass a signer that announced RS512 and hashed with SHA-256,
			// which is the failure worth catching: every verifier would
			// reject those signatures, and nothing here would say why.
			//
			// Verified against the hash the NAME promises, taken from the
			// name rather than from the signer, so the two have to agree.
			payload := []byte("the bytes a relying party will verify")
			signature, err := signer.Sign(t.Context(), payload)
			require.NoError(t, err)

			pub, ok := signer.PublicKey().(*rsa.PublicKey)
			require.True(t, ok, "SoftHSM gave us an RSA key")

			hash := hashForJWSName(t, alg)
			digest := hash.New()
			digest.Write(payload)
			require.NoError(t,
				rsa.VerifyPKCS1v15(pub, hash, digest.Sum(nil), signature),
				"%s must be signed with the hash its name names", alg)

			// The other two hashes must NOT verify it, so a signer that
			// hashed with the wrong one cannot pass by coincidence.
			for _, other := range []string{"RS256", "RS384", "RS512"} {
				if other == alg {
					continue
				}
				otherHash := hashForJWSName(t, other)
				otherDigest := otherHash.New()
				otherDigest.Write(payload)
				assert.Error(t,
					rsa.VerifyPKCS1v15(pub, otherHash, otherDigest.Sum(nil), signature),
					"a %s signature must not verify as %s", alg, other)
			}
		})
	}
}

// hashForJWSName maps the algorithm name to the hash RFC 7518 section 3.3
// pairs it with. Deliberately a second, independent statement of that
// pairing: asking the signer which hash it used would let a wrong answer
// agree with itself.
func hashForJWSName(t *testing.T, alg string) crypto.Hash {
	t.Helper()
	switch alg {
	case "RS256":
		return crypto.SHA256
	case "RS384":
		return crypto.SHA384
	case "RS512":
		return crypto.SHA512
	default:
		t.Fatalf("no hash known for %q", alg)
		return 0
	}
}

// TestPKCS11SignerRefusesAnAlgorithmTheKeyCannotProduce covers the other
// side of the same branch.
//
// Refused at construction rather than honoured: a signer that reports an
// algorithm its key cannot produce makes a signature every verifier
// rejects, so the failure would appear at the relying party instead of at
// the deployment that misconfigured it.
func TestPKCS11SignerRefusesAnAlgorithmTheKeyCannotProduce(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	hsm := setupLocalSoftHSM2(t)
	useSoftHSMConf(t, hsm)
	hsm.generateKeyPair(t, "RSA", "rsa-refused-alg")

	for name, alg := range map[string]string{
		"an EC algorithm on an RSA key":          "ES256",
		"PSS, which this package cannot produce": "PS256",
		"a name that is not a JWS algorithm":     "RS1",
	} {
		t.Run(name, func(t *testing.T) {
			signer, err := pki.NewPKCS11Signer(&pki.PKCS11Config{
				ModulePath: hsm.modulePath,
				SlotID:     hsm.slotID,
				PIN:        hsm.userPIN,
				KeyLabel:   "rsa-refused-alg",
				Algorithm:  alg,
			})
			require.Error(t, err)
			assert.Nil(t, signer)
			assert.Contains(t, err.Error(), "pki:")
		})
	}

	// The session is closed on that path, so the slot is still usable.
	// A constructor that returned an error while holding the session open
	// would exhaust the module after a few misconfigured starts.
	signer, err := pki.NewPKCS11Signer(&pki.PKCS11Config{
		ModulePath: hsm.modulePath,
		SlotID:     hsm.slotID,
		PIN:        hsm.userPIN,
		KeyLabel:   "rsa-refused-alg",
	})
	require.NoError(t, err, "the refused attempts must not have leaked their sessions")
	require.NoError(t, signer.Close())
}

// TestKeyLoaderRefusesAnAlgorithmTheHSMKeyCannotProduce: the loader asks
// the same question as the signer, and has to refuse on the same answer.
func TestKeyLoaderRefusesAnAlgorithmTheHSMKeyCannotProduce(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	hsm := setupLocalSoftHSM2(t)
	useSoftHSMConf(t, hsm)
	hsm.generateKeyPair(t, "RSA", "rsa-loader-alg")

	config := func(alg string) *pki.KeyConfig {
		return &pki.KeyConfig{
			PKCS11: &pki.PKCS11Config{
				ModulePath: hsm.modulePath,
				SlotID:     hsm.slotID,
				PIN:        hsm.userPIN,
				KeyLabel:   "rsa-loader-alg",
				Algorithm:  alg,
			},
			EnableHSM: true,
		}
	}

	km, err := pki.NewKeyLoader().LoadKeyMaterial(config("ES384"))
	require.Error(t, err)
	assert.Nil(t, km)

	// And the configured name is carried through when the key can produce it.
	km, err = pki.NewKeyLoader().LoadKeyMaterial(config("RS512"))
	require.NoError(t, err)
	require.NotNil(t, km.SigningMethod)
	assert.Equal(t, "RS512", km.SigningMethod.Alg())
}
