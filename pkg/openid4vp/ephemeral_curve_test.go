package openid4vp

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// curveByName is the mapping the tests check EphemeralKeyCurve against. It
// is written out here rather than taken from the function under test, so a
// change to that function has to be made twice to go unnoticed.
var curveByName = map[string]ecdh.Curve{
	"P-256": ecdh.P256(),
	"P-384": ecdh.P384(),
	"P-521": ecdh.P521(),
}

// TestEphemeralKeyCurveResolvesEverySupportedCurve walks
// SupportedEphemeralKeyCurves itself rather than a second list, so a curve
// added to the published set but not to the resolver fails here.
func TestEphemeralKeyCurveResolvesEverySupportedCurve(t *testing.T) {
	for _, name := range SupportedEphemeralKeyCurves {
		t.Run(name, func(t *testing.T) {
			curve, err := EphemeralKeyCurve(name)
			require.NoError(t, err)

			want, ok := curveByName[name]
			require.True(t, ok, "the test's own table is missing %s", name)
			assert.Equal(t, want, curve)

			// It has to be usable, not merely non-nil.
			key, err := curve.GenerateKey(rand.Reader)
			require.NoError(t, err)
			require.NotNil(t, key)
		})
	}
}

// TestEphemeralKeyCurveDefaultsWhenUnset pins that an absent setting and an
// explicit P-256 give the same curve. The config section may be missing
// entirely, which is the one case a struct-tag default cannot reach.
func TestEphemeralKeyCurveDefaultsWhenUnset(t *testing.T) {
	unset, err := EphemeralKeyCurve("")
	require.NoError(t, err)

	explicit, err := EphemeralKeyCurve(DefaultEphemeralKeyCurve)
	require.NoError(t, err)

	assert.Equal(t, explicit, unset)
	assert.Equal(t, ecdh.P256(), unset)
}

// TestDefaultEphemeralKeyCurveIsSupported keeps the advertised default
// inside the advertised set.
func TestDefaultEphemeralKeyCurveIsSupported(t *testing.T) {
	assert.Contains(t, SupportedEphemeralKeyCurves, DefaultEphemeralKeyCurve)
}

// TestEphemeralKeyCurveRefusesAnUnsupportedName checks the refusals one at
// a time, and by their exact text.
//
// The near-misses matter more than the obvious ones: a deployment that
// wrote "secp384r1" or left a trailing space meant P-384, and silently
// getting P-256 would leave it advertising and decrypting under a curve it
// did not choose, with nothing visible from the outside to say so.
func TestEphemeralKeyCurveRefusesAnUnsupportedName(t *testing.T) {
	for _, name := range []string{
		"secp384r1", // the SEC name for P-384
		"P-384 ",    // trailing space
		"p-384",     // wrong case
		"P-224",     // a real curve, outside the set
		"X25519",    // a real ECDH curve, but a different key type
		"prime256v1",
	} {
		t.Run(name, func(t *testing.T) {
			curve, err := EphemeralKeyCurve(name)
			require.Error(t, err)
			assert.Nil(t, curve)
			assert.Contains(t, err.Error(), "is not supported")
			// The refusal names what was asked for and what is on offer,
			// so an operator reading the log can fix it without the source.
			assert.Contains(t, err.Error(), name)
			assert.Contains(t, err.Error(), "P-256, P-384, P-521")
		})
	}
}

// TestCacheGeneratesOnTheConfiguredCurve is the point of the whole change:
// the key the cache hands out, and therefore the one advertised to the
// wallet, is on the curve the deployment asked for.
func TestCacheGeneratesOnTheConfiguredCurve(t *testing.T) {
	for _, name := range SupportedEphemeralKeyCurves {
		t.Run(name, func(t *testing.T) {
			curve, err := EphemeralKeyCurve(name)
			require.NoError(t, err)

			cache := NewEphemeralEncryptionKeyCacheOnCurve(time.Hour, curve)
			defer cache.Stop()

			privateKey, publicKey, err := cache.GenerateAndStore("kid-" + name)
			require.NoError(t, err)

			assert.Equal(t, name, crvOf(t, privateKey), "private half")
			assert.Equal(t, name, crvOf(t, publicKey), "public half")
		})
	}
}

// TestCacheDefaultsToP256 pins the default at the constructor every
// existing caller uses, so widening the set cannot quietly move it.
func TestCacheDefaultsToP256(t *testing.T) {
	cache := NewEphemeralEncryptionKeyCache(time.Hour)
	defer cache.Stop()

	assert.Equal(t, ecdh.P256(), cache.Curve())

	_, publicKey, err := cache.GenerateAndStore("kid")
	require.NoError(t, err)
	assert.Equal(t, DefaultEphemeralKeyCurve, crvOf(t, publicKey))
}

// TestEncryptedResponseRoundTripsOnEveryCurve is what makes the rest
// meaningful. Generating a P-384 key proves nothing on its own: the key is
// there to receive an ECDH-ES encrypted response, so each curve is taken
// through the real jwe.Encrypt/jwe.Decrypt pair the handlers use, with the
// public half a wallet would be given and the private half the cache kept.
func TestEncryptedResponseRoundTripsOnEveryCurve(t *testing.T) {
	for _, name := range SupportedEphemeralKeyCurves {
		t.Run(name, func(t *testing.T) {
			curve, err := EphemeralKeyCurve(name)
			require.NoError(t, err)

			cache := NewEphemeralEncryptionKeyCacheOnCurve(time.Hour, curve)
			defer cache.Stop()

			privateKey, publicKey, err := cache.GenerateAndStore("session")
			require.NoError(t, err)

			// Asserted before the round trip, not merely implied by it: a
			// cache that ignored its curve would hand back a P-256 pair,
			// and a P-256 pair round-trips perfectly. Without this the
			// subtest would pass three times over on the same curve and
			// report that P-384 and P-521 work.
			require.Equal(t, name, crvOf(t, publicKey))

			payload := []byte(`{"vp_token":"` + name + `"}`)

			encrypted, err := jwe.Encrypt(payload,
				jwe.WithKey(jwa.ECDH_ES(), publicKey),
				jwe.WithContentEncryption(jwa.A256GCM()))
			require.NoError(t, err, "a wallet must be able to encrypt to the advertised key")

			decrypted, err := jwe.Decrypt(encrypted, jwe.WithKey(jwa.ECDH_ES(), privateKey))
			require.NoError(t, err, "the verifier must be able to decrypt what it asked for")

			assert.Equal(t, payload, decrypted)
		})
	}
}

// crvOf reads a key's published curve name.
func crvOf(t *testing.T, key jwk.Key) string {
	t.Helper()
	var crv jwa.EllipticCurveAlgorithm
	require.NoError(t, key.Get("crv", &crv))
	return crv.String()
}
