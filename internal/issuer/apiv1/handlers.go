package apiv1

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/gen/issuer/apiv1_issuer"
	"github.com/sirosfoundation/siros-vc/internal/gen/registry/apiv1_registry"
	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/mdoc"
	"github.com/sirosfoundation/siros-vc/pkg/sdjwtvc"
)

// CreateCredentialRequest is the request for Credential
type CreateCredentialRequest struct {
	DocumentData []byte            `json:"document_data" validate:"required"`
	Scope        string            `json:"scope" validate:"required"`
	JWK          *apiv1_issuer.Jwk `json:"jwk" validate:"required"`
	Integrity    string            `json:"integrity" validate:"required"`
	VCTM         []byte            `json:"vctm" validate:"required"`
}

// CreateCredentialReply is the reply for Credential
type CreateCredentialReply struct {
	// Data *sdjwt.PresentationFlat `json:"data"`
	Data                   []*apiv1_issuer.Credential `json:"data"`
	TokenStatusListSection int64                      `json:"token_status_list_section"`
	TokenStatusListIndex   int64                      `json:"token_status_list_index"`
}

// MakeSDJWT creates a credential generically for any credential type
func (c *Client) MakeSDJWT(ctx context.Context, req *CreateCredentialRequest) (*CreateCredentialReply, error) {
	ctx, span := c.tracer.Start(ctx, "apiv1:CreateCredential")
	defer span.End()

	if err := helpers.Check(ctx, c.cfg, req, c.log); err != nil {
		c.log.Debug("Validation", "err", err)
		return nil, err
	}

	// Parsed before a status list entry is allocated, so an invalid VCTM
	// takes none. The same wording the builder's own parse uses.
	vctm := &sdjwtvc.VCTM{}
	if err := json.Unmarshal(req.VCTM, vctm); err != nil {
		c.log.Error(err, "failed to parse inline VCTM", "scope", req.Scope)
		return nil, fmt.Errorf("failed to parse inline VCTM: %w", err)
	}

	// Build credential options. The VCTM bytes and integrity hash come from
	// the caller (APIGW) which already loaded and verified them from config.
	// By accepting the VCTM inline the issuer never fetches arbitrary URLs,
	// eliminating SSRF risk while staying decoupled from credential-constructor
	// configuration.
	opts := &sdjwtvc.CredentialOptions{
		Integrity: req.Integrity,
	}

	// Call registry to allocate a status list entry for revocation support
	if c.registryClient == nil {
		return nil, fmt.Errorf("registry client not configured")
	}

	grpcReply, err := c.registryClient.TokenStatusListAddStatus(ctx, &apiv1_registry.TokenStatusListAddStatusRequest{
		Status: 0, // VALID status for new credential
	})
	if err != nil {
		c.log.Error(err, "failed to get status list entry from registry")
		return nil, fmt.Errorf("failed to allocate status list entry: %w", err)
	}

	opts.TokenStatusList = &sdjwtvc.TokenStatusListReference{
		Index: grpcReply.GetIndex(),
		URI:   grpcReply.GetStatusListUri(),
	}
	c.log.Debug("status list entry allocated", "section", grpcReply.GetSection(), "index", grpcReply.GetIndex(), "uri", grpcReply.GetStatusListUri())

	// Build SD-JWT using sdjwtvc package with the signer interface.
	// The VCTM bytes come from the caller (APIGW); BuildCredentialWithSigner
	// derives the vct claim from the VCTM's VCT field.
	sdClient := sdjwtvc.New()
	token, err := sdClient.BuildCredentialWithSigner(
		ctx,
		c.cfg.Issuer.JWTAttribute.Issuer,
		c.signer,
		req.VCTM,
		req.DocumentData,
		req.JWK,
		opts,
	)
	if err != nil {
		c.log.Error(err, "failed to create sdjwt", "scope", req.Scope)
		return nil, err
	}

	// The credential has left the issuer, so it is now a thing someone
	// may later have to revoke. The record carries the status list entry
	// that addresses it and the identity it was issued against, which is
	// what lets a revocation backend decide that a later event - a death
	// notice, a withdrawn entitlement - applies to this credential.
	//
	// After signing, deliberately: a record saying a credential was
	// issued when it was not is worse than a missing one. Before the
	// reply, equally deliberately, so fail_closed can still refuse.
	// vctm is the one parsed above, before the status entry was
	// allocated: the record names the same type the credential carries.
	if err := c.recordIssuance(issuedCredential{
		Format:       "dc+sd-jwt",
		Type:         vctm.VCT,
		Scope:        req.Scope,
		DocumentData: req.DocumentData,
	}, grpcReply); err != nil {
		return nil, err
	}

	reply := &CreateCredentialReply{
		Data: []*apiv1_issuer.Credential{
			{
				Credential: token,
			},
		},
		TokenStatusListSection: grpcReply.GetSection(),
		TokenStatusListIndex:   grpcReply.GetIndex(),
	}

	return reply, nil
}

// JWKS creates a credential
func (c *Client) JWKS(ctx context.Context, in *apiv1_issuer.Empty) (*apiv1_issuer.JwksReply, error) {
	_, span := c.tracer.Start(ctx, "apiv1:JWKS")
	defer span.End()

	keys := &apiv1_issuer.Keys{
		Keys: []*apiv1_issuer.Jwk{
			c.jwkProto,
		},
	}

	reply := &apiv1_issuer.JwksReply{
		Issuer: c.cfg.Issuer.JWTAttribute.Issuer,
		Jwks:   keys,
	}

	return reply, nil
}

// CreateMDocRequest is the request for creating an mdoc credential
type CreateMDocRequest struct {
	Scope           string `json:"scope" validate:"required"`
	DocumentData    []byte `json:"document_data" validate:"required"`
	DevicePublicKey []byte `json:"device_public_key" validate:"required"`
	DeviceKeyFormat string `json:"device_key_format"` // "cose", "jwk", or "x509"
	MDDL            []byte `json:"mddl" validate:"required"`
}

// CreateMDocReply is the reply for mDL credential creation
type CreateMDocReply struct {
	MDoc              []byte `json:"mdoc"`
	StatusListSection int64  `json:"status_list_section"`
	StatusListIndex   int64  `json:"status_list_index"`
	ValidFrom         string `json:"valid_from"`
	ValidUntil        string `json:"valid_until"`
}

// MakeMDoc creates credential per ISO 18013-5
func (c *Client) MakeMDoc(ctx context.Context, req *CreateMDocRequest) (*CreateMDocReply, error) {
	ctx, span := c.tracer.Start(ctx, "apiv1:MakeMDoc")
	defer span.End()
	c.log.Debug("MakeMDoc", "scope", req.Scope)

	if err := helpers.Check(ctx, c.cfg, req, c.log); err != nil {
		c.log.Debug("Validation", "err", err)
		return nil, err
	}

	// Check if mdoc issuer is initialized
	if c.mdocIssuer == nil {
		return nil, fmt.Errorf("mdoc issuer not configured")
	}

	// Parse device public key based on format
	keyFormat := req.DeviceKeyFormat
	if keyFormat == "" {
		keyFormat = "cose" // Default to COSE format
	}

	deviceKey, err := mdoc.ParseDeviceKey(req.DevicePublicKey, keyFormat)
	if err != nil {
		c.log.Error(err, "failed to parse device public key", "format", keyFormat)
		return nil, fmt.Errorf("failed to parse device public key: %w", err)
	}

	// Load the MDDL schema supplied inline by the caller (APIGW), which
	// already loaded and verified it from config — the issuer never fetches
	// arbitrary URLs itself, and never needs a doctype-specific Go struct.
	schema, err := mdoc.LoadMDDLSchema(req.MDDL)
	if err != nil {
		c.log.Error(err, "failed to load MDDL schema")
		return nil, fmt.Errorf("failed to load MDDL schema: %w", err)
	}

	// Size the IssuerSignedItem salts the way the circuit catalog says the
	// schema's declared zk_systems need them - see resolveZkSaltBytes. A
	// no-op for a schema that declares none, which is every non-ZK mdoc.
	saltBytes, err := c.resolveZkSaltBytes(ctx, schema)
	if err != nil {
		c.log.Error(err, "failed to resolve the ZK salt length", "doctype", schema.DocType)
		return nil, err
	}
	schema.ZkSaltBytes = saltBytes

	// Allocate status list entry for revocation support (if registry is configured)
	var statusSection, statusIndex int64
	var msoStatus *mdoc.MSOStatusList
	// Kept beyond the block so the audit record can address the
	// credential by the entry that was actually allocated.
	var statusReply *apiv1_registry.TokenStatusListAddStatusReply
	if c.registryClient != nil {
		grpcReply, err := c.registryClient.TokenStatusListAddStatus(ctx, &apiv1_registry.TokenStatusListAddStatusRequest{
			Status: 0, // VALID status for new credential
		})
		if err != nil {
			c.log.Info("failed to allocate status list entry, issuing without revocation support", "error", err)
		} else {
			statusReply = grpcReply
			statusSection = grpcReply.GetSection()
			statusIndex = grpcReply.GetIndex()
			if statusIndex >= 0 && grpcReply.GetStatusListUri() != "" {
				msoStatus = &mdoc.MSOStatusList{Idx: uint64(statusIndex), URI: grpcReply.GetStatusListUri()}
			}
			c.log.Debug("status list entry allocated for mdoc", "section", statusSection, "index", statusIndex)
		}
	}

	// Issue the mdoc
	issuanceReq := &mdoc.IssuanceRequest{
		DevicePublicKey: deviceKey,
		DocumentData:    req.DocumentData,
		Schema:          schema,
		Status:          msoStatus,
	}

	issued, err := c.mdocIssuer.Issue(issuanceReq)
	if err != nil {
		c.log.Error(err, "failed to issue mdoc")
		return nil, fmt.Errorf("failed to issue mdoc: %w", err)
	}

	// An mdoc may be issued with no status entry at all, when no registry
	// is configured or the allocation failed above. There is then nothing
	// for a revocation backend to address, so the record cannot be made -
	// which fail_closed turns into a refusal, since a deployment that
	// requires an audit trail does not want an unrevocable credential
	// either.
	if err := c.recordIssuance(issuedCredential{
		Format:       "mso_mdoc",
		Type:         schema.DocType,
		Scope:        req.Scope,
		DocumentData: req.DocumentData,
	}, statusReply); err != nil {
		return nil, err
	}

	// Encode the document to CBOR
	encoder, err := mdoc.NewCBOREncoder()
	if err != nil {
		return nil, fmt.Errorf("failed to create CBOR encoder: %w", err)
	}

	mdocBytes, err := encoder.Marshal(issued.DocumentMdoc)
	if err != nil {
		c.log.Error(err, "failed to encode mdoc")
		return nil, fmt.Errorf("failed to encode mdoc: %w", err)
	}

	reply := &CreateMDocReply{
		MDoc:              mdocBytes,
		StatusListSection: statusSection,
		StatusListIndex:   statusIndex,
		ValidFrom:         issued.ValidFrom.Format(time.RFC3339),
		ValidUntil:        issued.ValidUntil.Format(time.RFC3339),
	}

	return reply, nil
}
