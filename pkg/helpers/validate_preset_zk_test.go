package helpers

import (
	"errors"
	"testing"

	"github.com/go-playground/validator/v10"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// source_format only reaches the query through the circuit_zk format, so on
// any other it is refused rather than silently dropped. The value itself is
// not judged: an unknown source format must stay sendable for wallet testing.
func TestVerificationPresetScopeSourceFormat(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		scope   model.VerificationPresetScope
		wantTag string
	}{
		{
			name:    "without a format override is rejected",
			scope:   model.VerificationPresetScope{SourceFormat: openid4vp.SourceFormatMsoMdoc},
			wantTag: "source_format_requires_circuit_zk_format",
		},
		{
			name:    "on another format is rejected",
			scope:   model.VerificationPresetScope{Format: openid4vp.FormatMsoMdoc, SourceFormat: openid4vp.SourceFormatMsoMdoc},
			wantTag: "source_format_requires_circuit_zk_format",
		},
		{
			name:  "on circuit_zk is accepted",
			scope: model.VerificationPresetScope{Format: openid4vp.FormatZkpReq, SourceFormat: openid4vp.SourceFormatMsoMdoc},
		},
		{
			name:  "an unknown value on circuit_zk is accepted",
			scope: model.VerificationPresetScope{Format: openid4vp.FormatZkpReq, SourceFormat: "reserved_future_format"},
		},
		{
			name:  "circuit_zk without it is accepted",
			scope: model.VerificationPresetScope{Format: openid4vp.FormatZkpReq},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := v.Struct(tc.scope)
			if tc.wantTag == "" {
				if err != nil {
					t.Fatalf("expected acceptance, got: %v", err)
				}
				return
			}
			var verrs validator.ValidationErrors
			if !errors.As(err, &verrs) {
				t.Fatalf("expected validation errors, got %T: %v", err, err)
			}
			for _, ve := range verrs {
				if ve.Tag() == tc.wantTag {
					return
				}
			}
			t.Fatalf("expected a %q failure, got: %v", tc.wantTag, err)
		})
	}
}

// TestVerificationPresetScopeZKSystemType pins the "mso_mdoc_zk needs a
// zk_system_type" rule that VerificationPresetScope.ZKSystemType's doc
// comment has always claimed.
//
// Without it the failure surfaced much later, as a DCQL query carrying a ZK
// format and no system type - which a wallet reads as "no ZK system offered",
// indistinguishable from a wallet that cannot do ZK at all.
func TestVerificationPresetScopeZKSystemType(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}

	spec := []openid4vp.ZKSystemTypeSpec{{ID: "vega-mc-p256-v1-r12", System: "vega-mc-p256-v1"}}

	for _, tc := range []struct {
		name    string
		scope   model.VerificationPresetScope
		wantTag string
	}{
		{
			name:    "zk format without a system type is rejected",
			scope:   model.VerificationPresetScope{Format: openid4vp.FormatMsoMdocZk},
			wantTag: "zk_system_type_required_for_mso_mdoc_zk",
		},
		{
			// Inert rather than wrong-but-applied: a zk_system_type only
			// reaches the query through the ZK format.
			name:    "system type without the zk format is rejected",
			scope:   model.VerificationPresetScope{ZKSystemType: spec},
			wantTag: "zk_system_type_requires_mso_mdoc_zk_format",
		},
		{
			name:  "zk format with a system type is accepted",
			scope: model.VerificationPresetScope{Format: openid4vp.FormatMsoMdocZk, ZKSystemType: spec},
		},
		{
			name:  "neither is accepted - the override is optional",
			scope: model.VerificationPresetScope{},
		},
		{
			name:  "a non-ZK format override needs no system type",
			scope: model.VerificationPresetScope{Format: "mso_mdoc"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := v.Struct(tc.scope)
			if tc.wantTag == "" {
				if err != nil {
					t.Fatalf("expected acceptance, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection")
			}
			var verrs validator.ValidationErrors
			if !errors.As(err, &verrs) {
				t.Fatalf("expected validation errors, got %T: %v", err, err)
			}
			for _, ve := range verrs {
				if ve.Tag() == tc.wantTag {
					return
				}
			}
			t.Fatalf("expected a %q failure, got: %v", tc.wantTag, err)
		})
	}
}

// A req handle names the claim its result is published under, and a
// verified circuit_zk presentation already carries circuit_id and
// proof_system. A handle spelled like one of those overwrote the metadata
// instead of sitting beside it, so the credential said its proof system
// was a pseudonym, or its circuit was `true`.
//
// Refused at config load because the handles are the operator's own and
// nothing about the request on the wire is wrong - the collision is with
// what this verifier publishes about every presentation it verifies.
// What the req MEANS is still not judged here.
func TestVerificationPresetScopeReservedReqHandles(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		req     []openid4vp.ReqItem
		wantTag string
	}{
		{
			name:    "a pseudonym returned under the circuit id's name",
			req:     []openid4vp.ReqItem{{FnID: openid4vp.FunctionPseudonym, Return: nymauth.ClaimCircuitID}},
			wantTag: "req_return_is_a_reserved_claim",
		},
		{
			name:    "an age check returned under the proof system's name",
			req:     []openid4vp.ReqItem{{FnID: openid4vp.FunctionAgeCheck, Return: nymauth.ClaimProofSystem}},
			wantTag: "req_return_is_a_reserved_claim",
		},
		{
			name:    "one good handle does not excuse the other",
			req:     []openid4vp.ReqItem{{FnID: openid4vp.FunctionPseudonym, Return: "nym-1"}, {FnID: openid4vp.FunctionAgeCheck, Return: nymauth.ClaimCircuitID}},
			wantTag: "req_return_is_a_reserved_claim",
		},
		{
			name: "handles of their own are accepted",
			req:  []openid4vp.ReqItem{{FnID: openid4vp.FunctionPseudonym, Return: "nym-1"}, {FnID: openid4vp.FunctionAgeCheck, Return: "age-1"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := model.VerificationPresetScope{Format: openid4vp.FormatZkpReq, Req: tc.req}
			err := v.Struct(scope)
			if tc.wantTag == "" {
				if err != nil {
					t.Fatalf("expected acceptance, got: %v", err)
				}
				return
			}
			var verrs validator.ValidationErrors
			if !errors.As(err, &verrs) {
				t.Fatalf("expected validation errors, got %T: %v", err, err)
			}
			for _, ve := range verrs {
				if ve.Tag() == tc.wantTag {
					return
				}
			}
			t.Fatalf("expected a %q failure, got: %v", tc.wantTag, err)
		})
	}
}
