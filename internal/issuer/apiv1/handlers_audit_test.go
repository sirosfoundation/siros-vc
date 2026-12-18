package apiv1

import (
	"strings"
	"testing"

	apiv1_registry "github.com/sirosfoundation/siros-vc/internal/gen/registry/apiv1_registry"
)

// TestEveryIssuancePathRecordsItsCredential is the guard against a
// format being quietly unaudited.
//
// The issuer makes credentials in four shapes and every one of them
// allocates a status list entry, which is to say every one is revocable
// and so every one has to be accounted for. When the first version of
// this work landed, only MakeSDJWT emitted a record; the other three
// issued revocable credentials that the audit log never mentioned.
//
// This reads the source rather than driving the handlers, because the
// thing worth asserting is that no issuance path exists without a call
// - which a test of the paths it knows about cannot tell you.
func TestEveryIssuancePathRecordsItsCredential(t *testing.T) {
	for _, h := range []struct{ file, fn string }{
		{"handlers.go", "MakeSDJWT"},
		{"handlers.go", "MakeMDoc"},
		{"handlers_bbs.go", "MakeJWP"},
		{"handlers_vc20.go", "MakeVC20"},
	} {
		t.Run(h.fn, func(t *testing.T) {
			body := functionBody(t, h.file, h.fn)
			if !strings.Contains(body, "recordIssuance") {
				t.Errorf("%s issues a revocable credential but never calls recordIssuance; "+
					"it would be absent from the audit log", h.fn)
			}
		})
	}
}

// TestAStatuslessCredentialIsNotRecordedAsIfItHadOne. The record exists
// so a revocation backend can address the credential; without an entry
// there is nothing to address, and a record implying otherwise is worse
// than none.
func TestAStatuslessCredentialIsNotRecordedAsIfItHadOne(t *testing.T) {
	c := &Client{audit: enabledTestAudit(t)}
	err := c.auditCredentialIssued(issuedCredential{Format: "mso_mdoc", Type: "org.iso.18013.5.1.mDL"}, nil)
	if err == nil {
		t.Fatal("a credential with no status entry must not be recorded as if it had one")
	}
	if !strings.Contains(err.Error(), "status list entry") {
		t.Errorf("the error should name the missing entry, got: %v", err)
	}
}

// TestAnOutOfRangeStatusIndexIsRefused: the index is a JSON number a
// consumer uses to index a bitstring.
func TestAnOutOfRangeStatusIndexIsRefused(t *testing.T) {
	c := &Client{audit: enabledTestAudit(t)}
	reply := &apiv1_registry.TokenStatusListAddStatusReply{
		Index:         1 << 40,
		StatusListUri: "https://status.example/l/1",
	}
	if err := c.auditCredentialIssued(issuedCredential{Format: "dc+sd-jwt"}, reply); err == nil {
		t.Fatal("an index that cannot address a bitstring position must be refused")
	}
}

// TestTheSpecificW3CTypeIsRecorded, not the base type every W3C
// credential carries.
func TestTheSpecificW3CTypeIsRecorded(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []string
		want string
	}{
		"specific after base": {[]string{"VerifiableCredential", "DiplomaCredential"}, "DiplomaCredential"},
		"specific first":      {[]string{"DiplomaCredential", "VerifiableCredential"}, "DiplomaCredential"},
		"base only":           {[]string{"VerifiableCredential"}, "VerifiableCredential"},
		"empty":               {nil, ""},
		"blank entries":       {[]string{"", "VerifiableCredential", "X"}, "X"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := vc20Type(tc.in); got != tc.want {
				t.Errorf("vc20Type(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
