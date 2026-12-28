package apiv1

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sirosfoundation/go-siros-set/set"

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

// TestAnIssuedCredentialReachesTheLogWithItsStatusEntry. The tests above
// show what the record refuses; this one shows what it carries. The
// event exists so a consumer can drive a revocation backend from the
// audit stream alone, which it can only do if the entry the registry
// allocated, the type, the format and the scope the issuer matched all
// survive the trip into the signed record.
func TestAnIssuedCredentialReachesTheLogWithItsStatusEntry(t *testing.T) {
	a, read := recordingTestAudit(t)
	c := &Client{audit: a, log: testLogger(t)}

	err := c.auditCredentialIssued(issuedCredential{
		Format:       "mso_mdoc",
		Type:         "org.iso.18013.5.1.mDL",
		Scope:        "pid",
		DocumentData: []byte(`{"given_name":"Ada"}`),
	}, &apiv1_registry.TokenStatusListAddStatusReply{
		Index:         42,
		StatusListUri: "https://status.example/lists/7",
	})
	if err != nil {
		t.Fatalf("auditCredentialIssued: %v", err)
	}

	recs := read(t)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	ev, ok := recs[0].Events[set.EventCredentialIssued]
	if !ok {
		t.Fatalf("the record is not a credential-issued event: %v", recs[0].Events)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var got set.CredentialIssued
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("the event body is not a CredentialIssued: %v", err)
	}

	if got.Type != "org.iso.18013.5.1.mDL" {
		t.Errorf("type = %q", got.Type)
	}
	if got.Format != "mso_mdoc" {
		t.Errorf("format = %q", got.Format)
	}
	if got.Status == nil {
		t.Fatalf("the record carries no status entry, so nothing can revoke the credential: %s", raw)
	}
	if got.Status.StatusList.URI != "https://status.example/lists/7" {
		t.Errorf("status list uri = %q", got.Status.StatusList.URI)
	}
	if got.Status.StatusList.Index != 42 {
		t.Errorf("status list index = %d, want 42", got.Status.StatusList.Index)
	}
	if got.Identity == nil || got.Identity.Source != "pid" {
		t.Errorf("the record does not name the scope the issuer matched: %s", raw)
	}
	if got.Identity != nil && got.Identity.Claims["given_name"] != "Ada" {
		t.Errorf("the matched claims did not reach the record: %s", raw)
	}
}

// TestDocumentDataThatCannotBeReadIsRefused, rather than recorded as an
// issuance that matched on nothing. The matched identity is how a
// consumer decides a later event applies to this credential; a record
// that silently drops it is signed, permanent and useless for that.
func TestDocumentDataThatCannotBeReadIsRefused(t *testing.T) {
	c := &Client{audit: enabledTestAudit(t)}
	err := c.auditCredentialIssued(issuedCredential{
		Format:       "dc+sd-jwt",
		DocumentData: []byte("not json at all"),
	}, &apiv1_registry.TokenStatusListAddStatusReply{
		Index:         1,
		StatusListUri: "https://status.example/l/1",
	})
	if err == nil {
		t.Fatal("document data that cannot be read must not be recorded as an issuance with no claims")
	}
	if !strings.Contains(err.Error(), "document data") {
		t.Errorf("the error should name the document data, got: %v", err)
	}
}

// TestAnUnauditedIssuanceIsRefusedOnlyWhenFailClosed. Whether a
// credential may leave the issuer unaudited is the deployment's call: a
// pilot would rather issue than stop, an issuer under an audit
// obligation would rather stop. Both have to work, and getting the sense
// of the setting backwards would either strand a pilot or quietly issue
// unaudited credentials at the deployment that asked for the opposite.
func TestAnUnauditedIssuanceIsRefusedOnlyWhenFailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		failClosed bool
		wantErr    bool
	}{
		"fail open lets the issuance through": {false, false},
		"fail closed refuses the issuance":    {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Client{audit: failClosedTestAudit(t, tc.failClosed), log: testLogger(t)}

			// A nil reply is the failure under test: with no status
			// entry there is nothing for the record to address, so
			// auditCredentialIssued cannot write one.
			err := c.recordIssuance(issuedCredential{Format: "dc+sd-jwt", Scope: "pid"}, nil)

			if tc.wantErr && err == nil {
				t.Fatal("fail_closed is on, so an issuance that could not be audited must be refused")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("fail_closed is off, so the issuance must proceed: %v", err)
			}
		})
	}
}

// TestALargeIntegerClaimIsRecordedExactly.
//
// Document data is decoded on its way into a record that is signed and
// hash-chained, so a value that changes in transit is wrong permanently
// and cannot be corrected without breaking the chain that proves nothing
// was changed. Decoding into map[string]any makes every JSON number a
// float64, which holds integers exactly only below 2^53: a national
// identifier or an account number above that comes back as a neighbouring
// value, and a revocation backend hashing the real one would never match
// the record.
//
// 9007199254740993 is 2^53+1, the smallest integer a float64 cannot hold:
// it rounds to 9007199254740992.
func TestALargeIntegerClaimIsRecordedExactly(t *testing.T) {
	a, read := recordingTestAudit(t)
	c := &Client{audit: a, log: testLogger(t)}

	const exact = "9007199254740993"
	err := c.auditCredentialIssued(issuedCredential{
		Format:       "dc+sd-jwt",
		Type:         "urn:eudi:pid:1",
		Scope:        "pid",
		DocumentData: []byte(`{"account_number":` + exact + `}`),
	}, &apiv1_registry.TokenStatusListAddStatusReply{
		Index:         1,
		StatusListUri: "https://status.example/lists/1",
	})
	if err != nil {
		t.Fatalf("auditCredentialIssued: %v", err)
	}

	recs := read(t)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	// Read the value out of the parsed record itself rather than
	// re-decoding the event into set.CredentialIssued: that struct's
	// Claims is a map[string]any, so a plain json.Unmarshal of it would
	// turn the number back into a float64 and the assertion would be
	// measuring the test instead of the record. set.Parse already
	// decodes with UseNumber, so what it holds is what was signed.
	ev := recs[0].Events[set.EventCredentialIssued]
	identity, ok := ev["identity"].(map[string]any)
	if !ok {
		t.Fatalf("the record carries no matched identity: %v", ev)
	}
	claims, ok := identity["claims"].(map[string]any)
	if !ok {
		t.Fatalf("the matched identity carries no claims: %v", identity)
	}

	// Compared as text, because that is what a consumer joins on. A
	// float64 renders here as 9.007199254740992e+15.
	if v := fmt.Sprintf("%v", claims["account_number"]); v != exact {
		t.Errorf("account_number = %s, want %s: the number was rounded before it was signed", v, exact)
	}
}

// TestDocumentDataWithTrailingContentIsRefused keeps the switch to a
// streaming decoder from quietly widening what is accepted: json.Unmarshal
// refuses anything after the object, and a decoder reads one value and
// stops. Document data holding two objects is not something to sign half of.
func TestDocumentDataWithTrailingContentIsRefused(t *testing.T) {
	c := &Client{audit: enabledTestAudit(t)}
	err := c.auditCredentialIssued(issuedCredential{
		Format:       "dc+sd-jwt",
		Type:         "urn:eudi:pid:1",
		Scope:        "pid",
		DocumentData: []byte(`{"a":1}{"b":2}`),
	}, &apiv1_registry.TokenStatusListAddStatusReply{
		Index:         1,
		StatusListUri: "https://status.example/lists/1",
	})
	if err == nil {
		t.Fatal("document data with a second object was accepted")
	}
}

// TestARefusedIssuanceSaysNothingAboutWhy.
//
// Every caller of recordIssuance is a gRPC handler whose error crosses
// into the APIGW and leaves the credential endpoint as a wallet's
// response, and one of them passes it to grpcstatus.Error verbatim. The
// causes name internal structure - the audit destination's path, a
// sink's write failure, the shape of the document data - so the detail
// belongs in the log and not in the error.
func TestARefusedIssuanceSaysNothingAboutWhy(t *testing.T) {
	c := &Client{audit: failClosedTestAudit(t, true), log: testLogger(t)}

	err := c.recordIssuance(issuedCredential{
		Format:       "dc+sd-jwt",
		Type:         "urn:eudi:pid:1",
		Scope:        "pid",
		DocumentData: []byte(`not json at all`),
	}, &apiv1_registry.TokenStatusListAddStatusReply{
		Index:         1,
		StatusListUri: "https://status.example/lists/1",
	})
	if err == nil {
		t.Fatal("a fail-closed deployment accepted an issuance it could not record")
	}
	for _, leak := range []string{"not json at all", "invalid character", "document data"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("the error carries the cause %q to the caller: %s", leak, err)
		}
	}
}

// TestARefusedBBSIssuanceHandsBackItsStatusEntry.
//
// MakeJWP allocates a status entry marked VALID before the credential
// exists, and the comment where it does so states the rule: every path
// from there that fails hands it back. A fail-closed audit refusal is
// such a path - it withholds the credential - and was the one exception,
// leaving the registry answering VALID for an issuance that did not
// happen.
//
// Read from the source because the alternative is standing up a BBS
// issuer to exercise one branch, and because what is being pinned is the
// shape of the handler rather than a value it computes - the same reason
// TestEveryIssuancePathRecordsItsCredential reads it this way.
func TestARefusedBBSIssuanceHandsBackItsStatusEntry(t *testing.T) {
	body := functionBody(t, "handlers_bbs.go", "MakeJWP")

	i := strings.Index(body, "recordIssuance")
	if i < 0 {
		t.Fatal("MakeJWP no longer calls recordIssuance")
	}
	branch := body[i:]
	end := strings.Index(branch, "\n\treturn &CreateJWPReply{")
	if end < 0 {
		t.Fatal("MakeJWP no longer returns a CreateJWPReply after recording")
	}
	branch = branch[:end]

	if !strings.Contains(branch, "invalidateStatusEntry") {
		t.Errorf("the audit-refusal path does not hand back the status entry, "+
			"so the registry keeps a VALID entry for a credential that was withheld:\n%s", branch)
	}
}

// TestAFailedStartupClosesTheAuditLog.
//
// audit.New opens the destination and, under an interval fsync policy,
// starts the goroutine that flushes it. Every init after it can fail,
// and each returns without a Client - so cmd/issuer, which reaches the
// sink through that Client, never closes it. The handle and the
// goroutine are abandoned, and whatever is written but unsynced goes
// with them.
//
// Read from the source because the failure is a startup that does not
// happen: there is no Client left to ask, and the sink is not reachable
// from outside the function that opened it.
func TestAFailedStartupClosesTheAuditLog(t *testing.T) {
	body := functionBody(t, "client.go", "New")

	i := strings.Index(body, "c.audit = auditService")
	if i < 0 {
		t.Fatal("New no longer stores the audit service")
	}
	after := body[i:]

	if !strings.Contains(after, "auditService.Close(") {
		t.Errorf("New can return an error after opening the audit destination "+
			"without closing it, so the file handle and the interval fsync "+
			"goroutine outlive the failed startup:\n%s", after[:min(len(after), 600)])
	}
	// Guarded on the error, not unconditional: a startup that succeeds
	// must leave the sink open for the issuer to write to.
	if !strings.Contains(after, "if err == nil {") && !strings.Contains(after, "if err != nil {") {
		t.Error("the close is not conditional on New having failed")
	}
}

// TestAnUndeliverableIssuanceIsRefusedOnlyWhenFailClosed is the companion
// to TestAnUnauditedIssuanceIsRefusedOnlyWhenFailClosed, for the failure
// that one cannot reach.
//
// That test withholds the status entry, so the record is refused before a
// sink ever sees it. But the reason a deployment under an audit obligation
// turns fail_closed on is the collector going down, and there the record is
// built and signed and only the delivery fails. recordIssuance names "a
// sink's write failure" among the causes it deliberately keeps out of the
// wallet's error - so that path is intended, and this pins that it behaves
// the same way: refused when fail_closed, issued when not.
func TestAnUndeliverableIssuanceIsRefusedOnlyWhenFailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		failClosed bool
		wantErr    bool
	}{
		"fail open issues a credential the collector never got": {false, false},
		"fail closed refuses it":                                {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Client{audit: deadCollectorTestAudit(t, tc.failClosed), log: testLogger(t)}

			// A complete, valid issuance: the status entry is present and
			// the index addresses a real bitstring position, so nothing
			// here can fail on the way to the sink.
			err := c.recordIssuance(issuedCredential{
				Format:       "dc+sd-jwt",
				Type:         "urn:eudi:pid:1",
				Scope:        "pid",
				DocumentData: []byte(`{"given_name":"Ada"}`),
			}, &apiv1_registry.TokenStatusListAddStatusReply{
				Index:         42,
				StatusListUri: "https://status.example/lists/7",
			})

			if tc.wantErr {
				if err == nil {
					t.Fatal("fail_closed is on, so an issuance whose record could not be delivered must be refused")
				}
				// The wallet is told what happened and nothing about the
				// collector, the socket or the path.
				if !errors.Is(err, errAuditRefused) {
					t.Fatalf("the refusal must be errAuditRefused, got: %v", err)
				}
				for _, leak := range []string{"socket", "unix", "/tmp", "pipe"} {
					if strings.Contains(strings.ToLower(err.Error()), leak) {
						t.Errorf("the error names internal structure (%q): %v", leak, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("fail_closed is off, so the issuance must proceed: %v", err)
			}
		})
	}
}
