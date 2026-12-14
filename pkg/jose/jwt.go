package jose

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/sirosfoundation/siros-vc/pkg/pki"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// MakeJWT creates a signed JWT using pki.Signer.
// The pki.Signer interface supports both software keys and HSM.
func MakeJWT(ctx context.Context, header, body jwt.MapClaims, signer pki.Signer) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("signer cannot be nil")
	}

	// Build header with algorithm and key ID from signer
	headerCopy := make(jwt.MapClaims)
	maps.Copy(headerCopy, header)
	headerCopy["alg"] = signer.Algorithm()
	headerCopy["kid"] = signer.KeyID()

	// Encode header
	headerJSON, err := json.Marshal(headerCopy)
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %w", err)
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)

	// Encode payload
	payloadJSON, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("failed to marshal payload: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	// Create signing input
	signingInput := headerB64 + "." + payloadB64

	// Sign using the signer interface
	signature, err := signer.Sign(ctx, []byte(signingInput))
	if err != nil {
		return "", fmt.Errorf("failed to sign: %w", err)
	}

	// Ensure ECDSA signatures are in JWS format (IEEE P1363: fixed-size R||S).
	// Some Signer implementations (e.g., PKCS#11 HSMs, crypto.Signer wrappers)
	// may return ASN.1 DER-encoded signatures, which are not valid for JWS.
	// This normalization handles both formats transparently.
	signature, err = ensureJWSSignature(signature, signer.Algorithm())
	if err != nil {
		return "", fmt.Errorf("failed to normalize signature for JWS: %w", err)
	}

	// Encode signature
	signatureB64 := base64.RawURLEncoding.EncodeToString(signature)

	// Return complete JWT
	return signingInput + "." + signatureB64, nil
}

// GetSigningMethodFromKey determines the JWT signing method and
// algorithm name from the private key.
//
// IT REFUSES A KEY IT CANNOT NAME, and never falls back.
//
// The returned name becomes the JWT's `alg` header, which is a
// statement about how the signature was made and what a verifier must
// check it with. It used to answer "ES256" for an EC key on any
// unrecognised curve and for every key type it did not know -
// Ed25519, Ed448, ML-DSA, or nil - so a token could carry a header
// naming an algorithm nothing had signed it with. The signing step
// then failed with the jwt library's own type error, pointing at the
// method rather than at the key that chose it; where it did not fail,
// the verifier was told the wrong thing.
//
// Growing the list is how a new algorithm gets support here. The
// error names the key so the next one is a line, not an
// investigation.
func GetSigningMethodFromKey(privateKey any) (jwt.SigningMethod, string, error) {
	switch key := privateKey.(type) {
	case *rsa.PrivateKey:
		// RSA's identifier does not pin the key size, so this picks
		// the digest the key is large enough to be worth - the one
		// place where a size still decides an algorithm.
		switch size := key.N.BitLen(); {
		case size >= 4096:
			return jwt.SigningMethodRS512, "RS512", nil
		case size >= 3072:
			return jwt.SigningMethodRS384, "RS384", nil
		default:
			return jwt.SigningMethodRS256, "RS256", nil
		}

	case *ecdsa.PrivateKey:
		if key.Curve == nil {
			return nil, "", fmt.Errorf("the ECDSA signing key names no curve")
		}
		// The curve decides it: JOSE's ES256, ES384 and ES512 are
		// each specified for exactly one (RFC 7518, Section 3.4), so
		// a key on any other curve has no name here.
		switch name := key.Curve.Params().Name; name {
		case "P-256":
			return jwt.SigningMethodES256, "ES256", nil
		case "P-384":
			return jwt.SigningMethodES384, "ES384", nil
		case "P-521":
			return jwt.SigningMethodES512, "ES512", nil
		default:
			return nil, "", fmt.Errorf("no JOSE algorithm signs with an ECDSA key on %s; JWS registers ES256, ES384 and ES512, for P-256, P-384 and P-521", name)
		}

	case nil:
		return nil, "", fmt.Errorf("no signing key")

	default:
		return nil, "", fmt.Errorf("no JOSE algorithm is configured here for a %T signing key", privateKey)
	}
}

// ExtractClaim extracts a specific claim from a JWT without validation
func ExtractClaim(token string, claimName string) (any, error) {
	if token == "" {
		return nil, fmt.Errorf("token is empty")
	}

	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(token, claims)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JWT: %w", err)
	}

	value, ok := claims[claimName]
	if !ok {
		return nil, fmt.Errorf("claim %q not found", claimName)
	}

	return value, nil
}

// ParseJWTWithJWKHeader parses and validates a JWT where the public key is embedded in the JWT header as a JWK
// Returns the parsed claims, the token header, the JWK header, the key thumbprint, and any error
func ParseJWTWithJWKHeader(token string) (jwt.MapClaims, map[string]any, map[string]any, string, error) {
	if token == "" {
		return nil, nil, nil, "", fmt.Errorf("token is empty")
	}

	claims := jwt.MapClaims{}
	var jwkHeader map[string]any
	var tokenHeader map[string]any
	var thumbprint string

	_, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		// Capture the full header
		tokenHeader = t.Header

		// Extract JWK from header
		jwkClaim, ok := t.Header["jwk"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("missing or invalid jwk in token header")
		}
		jwkHeader = jwkClaim

		// Parse JWK and get signing key
		jwkBytes, err := json.Marshal(jwkClaim)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal JWK: %w", err)
		}

		key, err := jwk.ParseKey(jwkBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse JWK: %w", err)
		}

		// Calculate thumbprint (RFC 7638: base64url-encoded)
		tp, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("failed to calculate key thumbprint: %w", err)
		}
		thumbprint = base64.RawURLEncoding.EncodeToString(tp)

		// Export key for signature verification
		algRaw, exists := t.Header["alg"]
		if !exists {
			return nil, fmt.Errorf("missing alg in token header")
		}
		algStr, ok := algRaw.(string)
		if !ok {
			return nil, fmt.Errorf("invalid alg type in token header: expected string, got %T", algRaw)
		}
		switch jwt.GetSigningMethod(algStr).(type) {
		case *jwt.SigningMethodECDSA:
			var ecKey ecdsa.PublicKey
			if err := jwk.Export(key, &ecKey); err != nil {
				return nil, fmt.Errorf("failed to export ECDSA key: %w", err)
			}
			return &ecKey, nil
		case *jwt.SigningMethodRSA:
			var rsaKey rsa.PublicKey
			if err := jwk.Export(key, &rsaKey); err != nil {
				return nil, fmt.Errorf("failed to export RSA key: %w", err)
			}
			return &rsaKey, nil
		default:
			return nil, fmt.Errorf("unsupported signing method: %v", algStr)
		}
	})
	if err != nil {
		return nil, nil, nil, "", err
	}

	return claims, tokenHeader, jwkHeader, thumbprint, nil
}

// rsaAlgorithms are every JOSE algorithm an RSA key of sufficient size
// can produce. RFC 7518 section 3.1 registers all six against one key
// type, and nothing there ties the hash to the modulus.
var rsaAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}

// AlgorithmsForPublicKey names every JOSE algorithm a public key can
// produce, and REFUSES A KEY IT CANNOT NAME ONE FOR.
//
// It is the public-key counterpart of GetSigningMethodFromKey, for the
// places that hold only the public half - a pki.Signer's PublicKey, a
// `cnf` key, a certificate - and need to check an algorithm somebody
// else declared against the key it is declared for. A signer announcing
// ES256 while holding a P-384 key is a mismatch of the kind a
// polymorphic identifier invites, and the pair is what decides.
//
// It returns a SET, not a name, because for one key type the answer is
// genuinely plural. An ECDSA curve fixes its algorithm - P-256 signs
// ES256 and nothing else - and so does an Ed25519 or ML-DSA key. An RSA
// modulus fixes nothing: RFC 7518 section 3.1 registers RS256, RS384,
// RS512, PS256, PS384 and PS512 against the one key type, and the only
// size rule in it is sections 3.3 and 3.5's "A key of size 2048 bits or
// larger MUST be used". Reading the hash off the modulus - 4096 bits
// means RS512 - invents a constraint the specification does not make,
// and rejects a 2048-bit signer that is explicitly configured for
// RS512.
func AlgorithmsForPublicKey(publicKey any) ([]string, error) {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		// A TYPED NIL REACHES THIS CASE, not the `case nil` arm below,
		// and so does a key carrying no modulus; both panic on BitLen.
		if key == nil || key.N == nil {
			return nil, fmt.Errorf("the RSA key has no modulus")
		}
		// The one size rule there is, and it is a floor rather than a
		// selector: below it no RSA JOSE algorithm may be used at all.
		if size := key.N.BitLen(); size < 2048 {
			return nil, fmt.Errorf("RFC 7518 requires an RSA key of 2048 bits or larger, and this one is %d", size)
		}
		return slices.Clone(rsaAlgorithms), nil

	case *ecdsa.PublicKey:
		// As above: a typed nil arrives here, and reading Curve panics.
		if key == nil || key.Curve == nil {
			return nil, fmt.Errorf("the ECDSA key names no curve")
		}
		switch name := key.Curve.Params().Name; name {
		case "P-256":
			return []string{"ES256"}, nil
		case "P-384":
			return []string{"ES384"}, nil
		case "P-521":
			return []string{"ES512"}, nil
		default:
			return nil, fmt.Errorf("no JOSE algorithm signs with an ECDSA key on %s", name)
		}

	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("an Ed25519 public key is %d bytes, and this one is %d", ed25519.PublicKeySize, len(key))
		}
		// The polymorphic name, which is what JWS has carried for
		// Ed25519 since RFC 8037. RFC 9864 registers "Ed25519" as the
		// fully-specified replacement; this returns what a verifier
		// expects on the wire today.
		return []string{"EdDSA"}, nil

	case *mldsa.PublicKey:
		alg, err := MLDSAAlgorithm(key)
		if err != nil {
			return nil, err
		}
		return []string{alg}, nil

	case nil:
		return nil, fmt.Errorf("no public key")

	default:
		return nil, fmt.Errorf("no JOSE algorithm is configured here for a %T public key", publicKey)
	}
}
