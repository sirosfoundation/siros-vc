package apiv1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/sirosfoundation/go-siros-set/set"

	apiv1_registry "github.com/sirosfoundation/siros-vc/internal/gen/registry/apiv1_registry"
)

// issuedCredential is what the audit record needs to know about a
// credential, in terms no format owns.
//
// The issuer makes credentials in four shapes - SD-JWT VC, mdoc, blind
// BBS, W3C VC 2.0 - and every one of them allocates a status list entry,
// which is to say every one of them is revocable and so every one of
// them has to be accounted for. Taking the three things that are true of
// all four keeps the audit path from growing a branch per format, and
// keeps a fifth format from being quietly unaudited: the compiler asks
// for these fields at the call site.
type issuedCredential struct {
	// Format is the credential format: dc+sd-jwt, mso_mdoc, jwp,
	// ldp_vc.
	Format string
	// Type is what the credential says it is - a vct, a doctype, the
	// W3C types - in that format's own spelling.
	Type string
	// Scope names what the issuer matched the subject against.
	Scope string
	// DocumentData is the data the credential was issued from, as the
	// caller supplied it. What of it reaches the record is the
	// deployment's claim policy, not this call site's.
	DocumentData []byte
}

// auditCredentialIssued records an issuance as an RFC 8417 event.
//
// Everything comes from what the issuer already decided - the status
// entry the registry allocated, the type the caller asked for, the
// document data it issued against. Nothing is re-derived from the signed
// credential, so the record cannot drift from the thing it describes.
func (c *Client) auditCredentialIssued(cred issuedCredential, reply *apiv1_registry.TokenStatusListAddStatusReply) error {
	if !c.audit.Enabled() {
		return nil
	}
	if reply == nil {
		return fmt.Errorf("no status list entry: the record would have no way to address the credential")
	}

	idx := reply.GetIndex()
	if idx < 0 || idx > math.MaxInt32 {
		// Not theoretical: the index is a JSON number a consumer uses to
		// index a bitstring, and one that does not fit addresses nothing.
		return fmt.Errorf("status list index %d is out of range for an audit record", idx)
	}

	var claims map[string]any
	if len(cred.DocumentData) > 0 {
		// UseNumber, because the claim values are about to be hashed
		// into a signed record. A plain decode turns every JSON number
		// into a float64, which holds integers exactly only below 2^53:
		// an identity claim of 9007199254740993 comes back as
		// ...992, and the digest then stands for a value nobody
		// supplied. The record is signed and chained, so that is
		// permanent, and a revocation backend hashing the real
		// identifier would never match it.
		//
		// set.Parse already decodes this way for the same reason; the
		// reader's care is no use if the writer has already rounded.
		dec := json.NewDecoder(bytes.NewReader(cred.DocumentData))
		dec.UseNumber()
		if err := dec.Decode(&claims); err != nil {
			return fmt.Errorf("reading the document data: %w", err)
		}
		// Decode stops after one value where Unmarshal refuses trailing
		// data. Keep refusing it: document data holding a second object
		// is not something to sign half of.
		if dec.More() {
			return fmt.Errorf("reading the document data: trailing data after the object")
		}
	}

	return c.audit.CredentialIssued("", set.CredentialIssued{
		Type:   cred.Type,
		Format: cred.Format,
		Status: &set.CredentialStatus{
			StatusList: set.StatusListEntry{
				URI:   reply.GetStatusListUri(),
				Index: int(idx),
			},
		},
		Identity: &set.MatchedIdentity{Source: cred.Scope},
	}, claims)
}

// recordIssuance emits the record and decides what a failure to do so
// means.
//
// One place, because the answer is the same wherever a credential is
// made: log it, and refuse only where the deployment said an unaudited
// issuance is not acceptable. Four copies of that reasoning would be
// four chances to get it different.
func (c *Client) recordIssuance(cred issuedCredential, reply *apiv1_registry.TokenStatusListAddStatusReply) error {
	if err := c.auditCredentialIssued(cred, reply); err != nil {
		c.log.Error(err, "failed to record credential issuance in the audit log",
			"scope", cred.Scope, "format", cred.Format, "fail_closed", c.audit.FailClosed())
		if c.audit.FailClosed() {
			// The cause stays in the line above and does not go into
			// this error. Every caller is a gRPC handler whose error
			// crosses into the APIGW and out of the credential endpoint
			// to a wallet, and the causes here name internal structure:
			// the audit destination's path, a sink's write failure, the
			// shape of the document data. The wallet can do nothing with
			// any of it, and one of the handlers passes this straight to
			// grpcstatus.Error.
			return errAuditRefused
		}
	}
	return nil
}

// errAuditRefused is what a caller may show for an issuance that could
// not be recorded. It says what happened and nothing about how.
var errAuditRefused = errors.New("the credential could not be recorded in the audit log")

// vc20Type names a W3C credential in one string.
//
// A VC 2.0 credential carries a list of types, always including the base
// "VerifiableCredential". The specific one is what identifies it, so
// that is what the record says; the base type alone is the answer only
// when there is nothing more specific.
func vc20Type(types []string) string {
	for _, t := range types {
		if t != "" && t != "VerifiableCredential" {
			return t
		}
	}
	if len(types) > 0 {
		return types[0]
	}
	return ""
}
