package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"math/big"
	"sync"

	"github.com/miekg/pkcs11"
)

// PKCS11Config holds configuration for PKCS#11 HSM connection.
type PKCS11Config struct {
	// ModulePath is the path to the PKCS#11 library
	ModulePath string `yaml:"module_path" doc_example:"\"/usr/lib/softhsm/libsofthsm2.so\""`
	// SlotID is the HSM slot ID
	SlotID uint `yaml:"slot_id" doc_example:"0"`
	// PIN is the user PIN for the slot
	PIN string `yaml:"pin" doc_example:"\"1234\""`
	// KeyLabel is the label of the key to use
	KeyLabel string `yaml:"key_label" doc_example:"\"my-signing-key\""`
	// KeyID is the identifier for the JWT kid header
	KeyID string `yaml:"key_id" doc_example:"\"key-1\""`
	// Algorithm names the JWS algorithm this key signs with. Optional;
	// empty means the algorithm follows the key.
	//
	// It exists because an RSA key does not name its own hash. An EC key
	// does - the curve fixes it - so for those this can only confirm what
	// the key already says and is refused when it contradicts it. For RSA
	// the default is RS256, and this is the only way to ask for RS384 or
	// RS512. Supported values: "RS256" (default for RSA), "RS384",
	// "RS512", "ES256", "ES384", "ES512". PS* is not among them: this
	// package signs RSA with PKCS#1 v1.5, never PSS.
	//
	// The default used to be taken from the modulus: 4096 bits meant
	// RS512. No specification ties the two (RFC 7518 section 3.3 pairs
	// the names with the hash alone), and a deployment that grew its key
	// silently renamed its algorithm and was refused by relying parties
	// configured for RS256.
	Algorithm string `yaml:"algorithm,omitempty" validate:"omitempty,oneof=RS256 RS384 RS512 ES256 ES384 ES512" doc_example:"\"RS256\""`
}

// PKCS11Signer implements Signer using a PKCS#11 HSM.
type PKCS11Signer struct {
	// mu serialises the SignInit/Sign pair below.
	//
	// One session is held for the signer's whole life, and a PKCS#11
	// session carries ONE operation at a time: C_SignInit starts it and
	// C_Sign finishes it. Two goroutines interleaving those four calls
	// on one session get CKR_OPERATION_ACTIVE at best, and at worst one
	// signature made under the other's mechanism.
	//
	// Here rather than in each caller, because the constraint belongs to
	// the session and not to whoever happens to hold the signer: two
	// unrelated components handed the same *PKCS11Signer cannot
	// coordinate, and nothing in the type's signature tells them they
	// would have to. PKCS11ECDH in this package already serialises its
	// own session for the same reason.
	//
	// Close takes it too, so a teardown waits for a signature already
	// inside the module rather than closing the session under it. A
	// caller can abandon a Sign that is still running - a context
	// deadline returns to the caller while the goroutine stays in the C
	// call - and without this, Close would free the module and nil the
	// context out from under it.
	mu sync.Mutex
	// closed is set by Close, under mu, so a Sign that arrives after it
	// is refused rather than dereferencing a nil ctx.
	closed     bool
	ctx        *pkcs11.Ctx
	module     *pkcs11Module
	session    pkcs11.SessionHandle
	privateKey pkcs11.ObjectHandle
	publicKey  any
	algorithm  string
	keyID      string
	keyType    uint
}

// NewPKCS11Signer creates a new PKCS11Signer from HSM configuration.
func NewPKCS11Signer(config *PKCS11Config) (*PKCS11Signer, error) {
	// Through the registry, not pkcs11.New + Initialize: C_Initialize is
	// library-wide, so a signer that opened the module itself could neither
	// start alongside another user of the same module nor stop without
	// finalizing it under them. See pkcs11_module.go.
	module, err := acquireModule(config.ModulePath)
	if err != nil {
		return nil, err
	}
	ctx := module.ctx

	session, err := ctx.OpenSession(config.SlotID, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		releaseModule(module)
		return nil, fmt.Errorf("failed to open session: %w", err)
	}

	if err := loginSession(ctx, session, config.PIN); err != nil {
		ctx.CloseSession(session)
		releaseModule(module)
		return nil, fmt.Errorf("failed to login: %w", err)
	}

	s := &PKCS11Signer{
		ctx:     ctx,
		module:  module,
		session: session,
		keyID:   config.KeyID,
	}

	if err := s.findKey(config.KeyLabel); err != nil {
		s.Close()
		return nil, err
	}

	// A configured algorithm is applied after the key is known, so it can
	// be checked against it. Refused here rather than honoured: a signer
	// that reports an algorithm its key cannot produce makes a signature
	// every verifier rejects, and the failure then appears at the relying
	// party instead of at the deployment that misconfigured it.
	if config.Algorithm != "" {
		method, err := SigningMethodForKey(s.publicKey, config.Algorithm)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.algorithm = method.Alg()
	}

	return s, nil
}

// findKey locates the private key by label and extracts the public key.
func (s *PKCS11Signer) findKey(label string) error {
	// Find private key
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}

	if err := s.ctx.FindObjectsInit(s.session, template); err != nil {
		return fmt.Errorf("failed to init find objects: %w", err)
	}

	objs, _, err := s.ctx.FindObjects(s.session, 1)
	if err != nil {
		s.ctx.FindObjectsFinal(s.session)
		return fmt.Errorf("failed to find objects: %w", err)
	}

	if err := s.ctx.FindObjectsFinal(s.session); err != nil {
		return fmt.Errorf("failed to finalize find objects: %w", err)
	}

	if len(objs) == 0 {
		return fmt.Errorf("private key not found: %s", label)
	}

	s.privateKey = objs[0]

	// Get key type
	attrs, err := s.ctx.GetAttributeValue(s.session, s.privateKey, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
	})
	if err != nil {
		return fmt.Errorf("failed to get key type: %w", err)
	}

	s.keyType = bytesToUint(attrs[0].Value)

	// Find and extract public key
	if err := s.extractPublicKey(label); err != nil {
		return err
	}

	return nil
}

// extractPublicKey finds the public key and extracts it for verification.
func (s *PKCS11Signer) extractPublicKey(label string) error {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}

	if err := s.ctx.FindObjectsInit(s.session, template); err != nil {
		return fmt.Errorf("failed to init find public key: %w", err)
	}

	objs, _, err := s.ctx.FindObjects(s.session, 1)
	if err != nil {
		s.ctx.FindObjectsFinal(s.session)
		return fmt.Errorf("failed to find public key: %w", err)
	}

	if err := s.ctx.FindObjectsFinal(s.session); err != nil {
		return fmt.Errorf("failed to finalize find public key: %w", err)
	}

	if len(objs) == 0 {
		return fmt.Errorf("public key not found: %s", label)
	}

	pubKeyHandle := objs[0]

	switch s.keyType {
	case pkcs11.CKK_RSA:
		return s.extractRSAPublicKey(pubKeyHandle)
	case pkcs11.CKK_EC:
		return s.extractECPublicKey(pubKeyHandle)
	default:
		return fmt.Errorf("unsupported key type: %d", s.keyType)
	}
}

// extractRSAPublicKey extracts RSA public key from HSM.
func (s *PKCS11Signer) extractRSAPublicKey(handle pkcs11.ObjectHandle) error {
	attrs, err := s.ctx.GetAttributeValue(s.session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil),
	})
	if err != nil {
		return fmt.Errorf("failed to get RSA public key attributes: %w", err)
	}

	n := new(big.Int).SetBytes(attrs[0].Value)
	e := int(new(big.Int).SetBytes(attrs[1].Value).Int64())

	s.publicKey = &rsa.PublicKey{N: n, E: e}

	// The modulus does not choose the hash; see key_algorithm.go. A
	// deployment that wants another name sets pkcs11.algorithm, which
	// NewPKCS11Signer applies after this.
	s.algorithm = DefaultRSASigningMethod.Alg()

	return nil
}

// extractECPublicKey extracts ECDSA public key from HSM.
func (s *PKCS11Signer) extractECPublicKey(handle pkcs11.ObjectHandle) error {
	attrs, err := s.ctx.GetAttributeValue(s.session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return fmt.Errorf("failed to get EC public key attributes: %w", err)
	}

	// Parse curve OID
	curve, err := parseCurveOID(attrs[0].Value)
	if err != nil {
		return err
	}

	point, err := ecPointFromAttribute(attrs[1].Value, curve)
	if err != nil {
		return err
	}
	keyLen := (curve.Params().BitSize + 7) / 8

	x := new(big.Int).SetBytes(point[1 : 1+keyLen])
	y := new(big.Int).SetBytes(point[1+keyLen:])

	s.publicKey = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}

	// Determine algorithm based on curve
	switch curve.Params().BitSize {
	case 384:
		s.algorithm = "ES384"
	case 521:
		s.algorithm = "ES512"
	default:
		s.algorithm = "ES256"
	}

	return nil
}

// Sign signs data using the HSM.
func (s *PKCS11Signer) Sign(ctx context.Context, data []byte) ([]byte, error) {
	var mechanism *pkcs11.Mechanism
	var hash crypto.Hash

	switch s.keyType {
	case pkcs11.CKK_RSA:
		mechanism, hash = s.rsaMechanism()
	case pkcs11.CKK_EC:
		mechanism, hash = s.ecdsaMechanism()
	default:
		return nil, fmt.Errorf("unsupported key type: %d", s.keyType)
	}

	// Hash the data
	h := hash.New()
	h.Write(data)
	hashed := h.Sum(nil)

	// CKM_RSA_PKCS pads and nothing else, so the DigestInfo has to be built
	// here - see pkcs11_rsa_digestinfo.go, and keyloader_pkcs11.go, which
	// already signs this way.
	//
	// This used to hand the bare digest to CKM_SHA256_RSA_PKCS, a mechanism
	// that hashes its own input: the token signed SHA-256 of the digest, so
	// every RSA signature was made over a double hash and no RS256/384/512
	// verifier anywhere would accept one. EC was unaffected - CKM_ECDSA
	// signs the digest it is given.
	if s.keyType == pkcs11.CKK_RSA {
		wrapped, err := pkcs1v15DigestInfo(hashed, hash)
		if err != nil {
			return nil, fmt.Errorf("wrapping the digest for CKM_RSA_PKCS: %w", err)
		}
		hashed = wrapped
	}

	// Sign with HSM. One operation per session: see PKCS11Signer.mu.
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || s.ctx == nil {
		return nil, fmt.Errorf("the PKCS#11 session is closed")
	}

	if err := s.ctx.SignInit(s.session, []*pkcs11.Mechanism{mechanism}, s.privateKey); err != nil {
		return nil, fmt.Errorf("failed to init sign: %w", err)
	}

	sig, err := s.ctx.Sign(s.session, hashed)
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}

	return sig, nil
}

// Algorithm returns the JWT algorithm name.
func (s *PKCS11Signer) Algorithm() string {
	return s.algorithm
}

// KeyID returns the key identifier.
func (s *PKCS11Signer) KeyID() string {
	return s.keyID
}

// PublicKey returns the public key.
func (s *PKCS11Signer) PublicKey() any {
	return s.publicKey
}

// Close releases HSM resources.
//
// Under mu, so it waits for a signature already inside the module
// instead of closing the session beneath it, and idempotent, because
// releasing the module twice would take it away from another user.
func (s *PKCS11Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closed = true
	if s.ctx != nil {
		// No Logout: it is token-wide, so it would log out every other
		// session this process holds on the same slot. Closing the last
		// session logs the application out by itself.
		s.ctx.CloseSession(s.session)
		// releaseModule rather than Finalize: the module is shared, and
		// finalizing it here would close it for every other session in the
		// process. It is finalized when the last user releases it.
		releaseModule(s.module)
		s.ctx, s.module = nil, nil
	}
	return nil
}

// rsaMechanism returns the PKCS#11 mechanism for RSA signing.
//
// CKM_RSA_PKCS for every size, never the CKM_SHA*_RSA_PKCS variants: those
// hash their input themselves, and Sign has already hashed. The DigestInfo
// the padding-only mechanism needs is built in Sign.
func (s *PKCS11Signer) rsaMechanism() (*pkcs11.Mechanism, crypto.Hash) {
	switch s.algorithm {
	case "RS384":
		return pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil), crypto.SHA384
	case "RS512":
		return pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil), crypto.SHA512
	default:
		return pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil), crypto.SHA256
	}
}

// ecdsaMechanism returns the PKCS#11 mechanism for ECDSA signing.
func (s *PKCS11Signer) ecdsaMechanism() (*pkcs11.Mechanism, crypto.Hash) {
	switch s.algorithm {
	case "ES384":
		return pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil), crypto.SHA384
	case "ES512":
		return pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil), crypto.SHA512
	default:
		return pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil), crypto.SHA256
	}
}
