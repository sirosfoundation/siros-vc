package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf8"
)

// jwkThumbprintMembers lists, per kty, the members a JWK thumbprint covers,
// in lexicographic order: RFC 7638 section 3.2 for EC, RSA and oct, RFC 8037
// section 2 for OKP and RFC 9964 section 6 for AKP. They are also the members
// that carry a public key, so two public JWKs are the same key exactly when
// they agree on them.
var jwkThumbprintMembers = map[string][]string{
	"AKP": {"alg", "kty", "pub"},
	"EC":  {"crv", "kty", "x", "y"},
	"OKP": {"crv", "kty", "x"},
	"RSA": {"e", "kty", "n"},
	"oct": {"k", "kty"},
}

// JWKThumbprintInput returns the JSON object that RFC 7638 section 3 hashes
// for jwk: its required members in lexicographic order, without whitespace.
// Every required member must be a non-empty string. The members are hashed
// as they are: ParsePublicKeyJWK is what checks their encoding.
func JWKThumbprintInput(jwk map[string]any) ([]byte, error) {
	kty, ok := jwk["kty"].(string)
	if !ok {
		return nil, errors.New("cryptoutil: JWK has no kty")
	}
	members, ok := jwkThumbprintMembers[kty]
	if !ok {
		return nil, fmt.Errorf("cryptoutil: unsupported JWK key type %q", kty)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	buf.WriteByte('{')
	for i, m := range members {
		v, ok := jwk[m].(string)
		if !ok || v == "" {
			return nil, fmt.Errorf("cryptoutil: %s JWK member %q is missing or not a string", kty, m)
		}
		// The encoder would replace invalid UTF-8 with U+FFFD, giving
		// different values the same thumbprint.
		if !utf8.ValidString(v) {
			return nil, fmt.Errorf("cryptoutil: %s JWK member %q is not valid UTF-8", kty, m)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := enc.Encode(m); err != nil {
			return nil, err
		}
		buf.Truncate(buf.Len() - 1) // Encode appends a newline
		buf.WriteByte(':')
		if err := enc.Encode(v); err != nil {
			return nil, err
		}
		buf.Truncate(buf.Len() - 1)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// JWKThumbprint returns the RFC 7638 SHA-256 JWK thumbprint of jwk,
// base64url-encoded without padding.
func JWKThumbprint(jwk map[string]any) (string, error) {
	in, err := JWKThumbprintInput(jwk)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(in)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// JWKsMatch reports whether two JWKs hold the same public key: both are
// public key types (EC, RSA, OKP or AKP) and agree on every member their
// thumbprint covers. Other members (kid, use, private parts) are ignored. A
// JWK that lacks a required member matches nothing.
func JWKsMatch(a, b map[string]any) bool {
	if kty, _ := a["kty"].(string); kty == "oct" {
		return false
	}
	ia, err := JWKThumbprintInput(a)
	if err != nil {
		return false
	}
	ib, err := JWKThumbprintInput(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ia, ib)
}

// akpPublicKeyToJWK and parseAKPPublicKey handle ML-DSA keys. They are set
// when crypto/mldsa is available (Go 1.27 and later).
var (
	akpPublicKeyToJWK func(pub crypto.PublicKey) (map[string]string, bool)
	parseAKPPublicKey func(alg string, pub []byte) (crypto.PublicKey, error)
)

// PublicKeyToJWK returns the public members of the JWK for pub: the members
// its thumbprint covers, as strings. It supports ECDSA on P-256, P-384 and
// P-521, RSA, Ed25519, from Go 1.27 ML-DSA (*mldsa.PublicKey, as an AKP JWK
// per RFC 9964), and any key with a JWK() (map[string]any, error) method,
// such as go-cryptoutil/ed448's PublicKey.
func PublicKeyToJWK(pub crypto.PublicKey) (map[string]string, error) {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil {
			return nil, errors.New("cryptoutil: ECDSA key has no curve")
		}
		// X and Y are checked separately: ECDH below dereferences
		// them, so a key carrying a curve but no point PANICS rather
		// than returning the error an off-curve point gets. Keys here
		// come from credentials, so that is reachable input.
		//
		// Reading the deprecated fields is the only way to detect it.
		// Bytes() and ECDH() both panic on the same input rather than
		// reporting it, so there is no replacement API to move to,
		// and the deprecation is about MODIFYING raw coordinates and
		// doing arithmetic on them - neither of which this does.
		//nolint:staticcheck // SA1019: nil-checking X/Y has no non-deprecated equivalent.
		if key.X == nil || key.Y == nil {
			return nil, errors.New("cryptoutil: ECDSA key has no point")
		}
		crv := key.Curve.Params().Name
		switch crv {
		case "P-256", "P-384", "P-521":
		default:
			return nil, fmt.Errorf("cryptoutil: no JWK curve name for %s", crv)
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		ecdhKey, err := key.ECDH()
		if err != nil {
			return nil, fmt.Errorf("cryptoutil: converting ECDSA key: %w", err)
		}
		point := ecdhKey.Bytes() // 0x04 || X || Y
		if len(point) != 1+2*size {
			return nil, fmt.Errorf("cryptoutil: unexpected EC point length %d", len(point))
		}
		return map[string]string{
			"kty": "EC",
			"crv": crv,
			"x":   base64.RawURLEncoding.EncodeToString(point[1 : 1+size]),
			"y":   base64.RawURLEncoding.EncodeToString(point[1+size:]),
		}, nil
	case *rsa.PublicKey:
		// The same range ParsePublicKeyJWK accepts; a nil, zero or negative
		// modulus would encode as an empty or altered value.
		if key == nil || key.N == nil || key.N.Sign() <= 0 || key.E < 3 || int64(key.E) > 1<<31-1 {
			return nil, errors.New("cryptoutil: RSA key has an invalid modulus or exponent")
		}
		return map[string]string{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}, nil
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("cryptoutil: invalid Ed25519 public key size %d", len(key))
		}
		return map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(key)}, nil
	case interface {
		JWK() (map[string]any, error)
	}:
		jwk, err := key.JWK()
		if err != nil {
			return nil, fmt.Errorf("cryptoutil: %T: %w", pub, err)
		}
		return jwkPublicMembers(jwk)
	}
	if akpPublicKeyToJWK != nil {
		if jwk, ok := akpPublicKeyToJWK(pub); ok {
			return jwk, nil
		}
	}
	return nil, fmt.Errorf("cryptoutil: no JWK form for key type %T", pub)
}

// jwkPublicMembers keeps the members of jwk that its thumbprint covers.
func jwkPublicMembers(jwk map[string]any) (map[string]string, error) {
	if _, err := JWKThumbprintInput(jwk); err != nil {
		return nil, err
	}
	kty := jwk["kty"].(string)
	if kty == "oct" {
		return nil, errors.New("cryptoutil: an oct JWK is not a public key")
	}
	out := make(map[string]string, len(jwkThumbprintMembers[kty]))
	for _, m := range jwkThumbprintMembers[kty] {
		out[m] = jwk[m].(string)
	}
	return out, nil
}

// ParsePublicKeyJWK parses the public key in jwk. It accepts the key types
// PublicKeyToJWK produces natively and returns the same Go types. Members that carry
// bytes must be unpadded base64url of the exact size the key type needs.
func ParsePublicKeyJWK(jwk map[string]any) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "EC":
		crv, _ := jwk["crv"].(string)
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("cryptoutil: unsupported EC JWK curve %q", crv)
		}
		size := (curve.Params().BitSize + 7) / 8
		x, err := jwkBytes(jwk, "x", size)
		if err != nil {
			return nil, err
		}
		y, err := jwkBytes(jwk, "y", size)
		if err != nil {
			return nil, err
		}
		return ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{0x04}, x...), y...))
	case "RSA":
		n, err := jwkBytes(jwk, "n", 0)
		if err != nil {
			return nil, err
		}
		e, err := jwkBytes(jwk, "e", 0)
		if err != nil {
			return nil, err
		}
		// RFC 7518 section 2 (Base64urlUInt): the minimum number of octets,
		// so no leading zero; this also refuses a zero modulus.
		if n[0] == 0 || e[0] == 0 {
			return nil, errors.New("cryptoutil: RSA JWK n or e is not minimal-length")
		}
		eInt := new(big.Int).SetBytes(e)
		if !eInt.IsInt64() || eInt.Int64() < 3 || eInt.Int64() > 1<<31-1 {
			return nil, errors.New("cryptoutil: RSA JWK exponent out of range")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(eInt.Int64())}, nil
	case "OKP":
		crv, _ := jwk["crv"].(string)
		switch crv {
		case "Ed25519":
			x, err := jwkBytes(jwk, "x", ed25519.PublicKeySize)
			if err != nil {
				return nil, err
			}
			return ed25519.PublicKey(x), nil
		case "Ed448":
			return nil, errors.New("cryptoutil: parse Ed448 JWKs with go-cryptoutil/ed448 ParseJWK")
		default:
			return nil, fmt.Errorf("cryptoutil: unsupported OKP JWK curve %q", crv)
		}
	case "AKP":
		alg, _ := jwk["alg"].(string)
		if alg == "" {
			return nil, errors.New("cryptoutil: AKP JWK has no alg")
		}
		pub, err := jwkBytes(jwk, "pub", 0)
		if err != nil {
			return nil, err
		}
		if parseAKPPublicKey == nil {
			return nil, fmt.Errorf("cryptoutil: AKP JWK (%s) needs Go 1.27 or later", alg)
		}
		return parseAKPPublicKey(alg, pub)
	case "":
		return nil, errors.New("cryptoutil: JWK has no kty")
	default:
		return nil, fmt.Errorf("cryptoutil: unsupported JWK key type %q", kty)
	}
}

// jwkBytes decodes the base64url member m of jwk. A size above zero is the
// exact length the decoded value must have; zero only requires it non-empty.
func jwkBytes(jwk map[string]any, m string, size int) ([]byte, error) {
	s, ok := jwk[m].(string)
	if !ok || s == "" {
		return nil, fmt.Errorf("cryptoutil: JWK member %q is missing or not a string", m)
	}
	// The decoder skips CR and LF even in strict mode; a JWK member has none.
	if strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("cryptoutil: JWK member %q contains a line break", m)
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cryptoutil: JWK member %q is not base64url: %w", m, err)
	}
	if size > 0 && len(b) != size {
		return nil, fmt.Errorf("cryptoutil: JWK member %q is %d bytes, want %d", m, len(b), size)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("cryptoutil: JWK member %q is empty", m)
	}
	return b, nil
}
