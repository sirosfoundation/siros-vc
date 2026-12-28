package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/sirosfoundation/go-siros-set/set"
	"github.com/stretchr/testify/require"
)

// adapterAlgs is every algorithm pkg/jose.NewOpaqueSigner will carry, so
// every algorithm an issuer key can bring to the audit signer.
var adapterAlgs = []gojose.SignatureAlgorithm{
	gojose.RS256, gojose.RS384, gojose.RS512,
	gojose.ES256, gojose.ES384, gojose.ES512,
}

func signingKeyFor(t *testing.T, alg gojose.SignatureAlgorithm) crypto.Signer {
	t.Helper()
	switch alg {
	case gojose.ES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return k
	case gojose.ES384:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		return k
	case gojose.ES512:
		k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)
		return k
	case gojose.RS256, gojose.RS384, gojose.RS512:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return k
	}
	t.Fatalf("no key generator for %s", alg)
	return nil
}

// TestTheVerifiableSetIsExactlyWhatReadersAccept measures
// auditVerifiableAlgs against set.Parse rather than against the comment
// beside it.
//
// Two closed sets have to agree: the algorithms pkg/jose's adapter will
// sign with, and the ones go-siros-set will read back. Either can move
// under a dependency bump, and the failure that would cause - a chain of
// records nobody can verify - is silent in production and permanent once
// written. So the boundary is measured: sign a record with each
// algorithm the adapter offers and ask the library to parse it.
func TestTheVerifiableSetIsExactlyWhatReadersAccept(t *testing.T) {
	for _, alg := range adapterAlgs {
		t.Run(string(alg), func(t *testing.T) {
			key := signingKeyFor(t, alg)

			signer, err := set.NewSigner(key, alg, "k-1")
			require.NoError(t, err, "go-jose should sign with every algorithm the adapter carries")

			compact, err := set.NewRecord("https://issuer.example", set.EventKeyGenerate,
				map[string]any{"key_id": "k-1"}).Sign(signer)
			require.NoError(t, err)

			_, parseErr := set.Parse(compact, key.Public())
			readable := parseErr == nil

			require.Equal(t, readable, auditVerifiableAlgs[alg],
				"auditVerifiableAlgs says %v for %s but set.Parse says %v (%v)",
				auditVerifiableAlgs[alg], alg, readable, parseErr)

			// And the gate must follow the measurement, not the map.
			if readable {
				require.NoError(t, verifiableByReaders(alg))
			} else {
				require.Error(t, verifiableByReaders(alg),
					"a key that signs records no reader can parse must be refused at startup")
			}
		})
	}
}

// TestTheRefusalNamesWhatToUseInstead keeps the startup error actionable:
// an operator reading it has to learn which key would work.
func TestTheRefusalNamesWhatToUseInstead(t *testing.T) {
	err := verifiableByReaders(gojose.RS256)
	require.Error(t, err)
	require.Contains(t, err.Error(), "RS256")
	require.Contains(t, err.Error(), "ES256")
	require.Contains(t, err.Error(), "ES384")
}
