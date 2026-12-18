package apiv1

import (
	"encoding/json"
	"fmt"
	"math"

	"github.com/sirosfoundation/go-siros-set/set"

	apiv1_registry "github.com/sirosfoundation/siros-vc/internal/gen/registry/apiv1_registry"
	"github.com/sirosfoundation/siros-vc/pkg/sdjwtvc"
)

// auditCredentialIssued records an issuance as an RFC 8417 event.
//
// Everything here comes from what the issuer already decided: the status
// list entry the registry allocated, the type from the credential's own
// VCTM, and the document data it issued against. Nothing is re-derived
// from the signed token, so the record cannot drift from the credential
// it describes.
//
// What of the identity claims reaches the record is the deployment's
// policy - see model.AuditClaims. The call site passes everything and
// lets the policy narrow it, because the choice is one a deployment
// makes once, not one a handler makes per request.
func (c *Client) auditCredentialIssued(req *CreateCredentialRequest, reply *apiv1_registry.TokenStatusListAddStatusReply) error {
	if !c.audit.Enabled() {
		return nil
	}

	idx := reply.GetIndex()
	if idx < 0 || idx > math.MaxInt32 {
		// Not a theoretical guard: the record's index is a JSON number a
		// consumer will index a bitstring with, and a value that does not
		// fit is a handle to nothing.
		return fmt.Errorf("status list index %d is out of range for an audit record", idx)
	}

	var vctm sdjwtvc.VCTM
	if err := json.Unmarshal(req.VCTM, &vctm); err != nil {
		return fmt.Errorf("reading the credential type from the vctm: %w", err)
	}

	var claims map[string]any
	if len(req.DocumentData) > 0 {
		if err := json.Unmarshal(req.DocumentData, &claims); err != nil {
			return fmt.Errorf("reading the document data: %w", err)
		}
	}

	return c.audit.CredentialIssued("", set.CredentialIssued{
		Type:   vctm.VCT,
		Format: "dc+sd-jwt",
		Status: &set.CredentialStatus{
			StatusList: set.StatusListEntry{
				URI:   reply.GetStatusListUri(),
				Index: int(idx),
			},
		},
		Identity: &set.MatchedIdentity{
			Source: req.Scope,
		},
	}, claims)
}
