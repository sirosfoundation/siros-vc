//go:build go1.27

package cryptoutil

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
)

// mldsaParameters maps the RFC 9964 alg names to the FIPS 204 parameter sets.
var mldsaParameters = map[string]mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(),
	"ML-DSA-65": mldsa.MLDSA65(),
	"ML-DSA-87": mldsa.MLDSA87(),
}

func init() {
	akpPublicKeyToJWK = func(pub crypto.PublicKey) (map[string]string, bool) {
		key, ok := pub.(*mldsa.PublicKey)
		if !ok || key == nil {
			return nil, false
		}
		params := key.Parameters()
		for alg, p := range mldsaParameters {
			if p == params {
				return map[string]string{
					"kty": "AKP",
					"alg": alg,
					"pub": base64.RawURLEncoding.EncodeToString(key.Bytes()),
				}, true
			}
		}
		return nil, false
	}
	parseAKPPublicKey = func(alg string, pub []byte) (crypto.PublicKey, error) {
		params, ok := mldsaParameters[alg]
		if !ok {
			return nil, fmt.Errorf("cryptoutil: unsupported AKP JWK alg %q", alg)
		}
		key, err := mldsa.NewPublicKey(params, pub)
		if err != nil {
			return nil, fmt.Errorf("cryptoutil: AKP JWK (%s): %w", alg, err)
		}
		return key, nil
	}
}
