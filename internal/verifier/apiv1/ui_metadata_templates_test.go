package apiv1

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/claimpath"
	"github.com/sirosfoundation/siros-vc/pkg/configuration"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func templateWith(id, name string, dcql *openid4vp.DCQL) *configuration.PresentationRequestTemplate {
	return &configuration.PresentationRequestTemplate{ID: id, Name: name, DCQLQuery: dcql}
}

func oneCredentialDCQL() *openid4vp.DCQL {
	return &openid4vp.DCQL{Credentials: []openid4vp.CredentialQuery{{
		ID:     "pid",
		Format: "dc+sd-jwt",
		Meta:   openid4vp.MetaQuery{VCTValues: []string{"urn:eudi:pid:1"}},
		Claims: []openid4vp.ClaimQuery{{Path: claimpath.Keys("family_name")}},
	}}}
}

// clientWithTemplates builds a Client carrying the given templates and, in
// presets, the configured preset names (value is unused by the code under
// test, which only asks whether the name is taken).
func clientWithTemplates(presets []string, templates ...*configuration.PresentationRequestTemplate) *Client {
	configured := map[string]model.PresetDefinition{}
	for _, name := range presets {
		configured[name] = model.PresetDefinition{}
	}
	return &Client{
		log:                   logger.NewSimple("test"),
		cfg:                   &model.Cfg{Verifier: &model.Verifier{Presets: configured}},
		presentationTemplates: templates,
	}
}

// The templates a deployment curates are the only thing the UI's
// preconfigured section can offer when verifier.presets is unset. They were
// loaded and then dropped, so the list was always empty (#64).
func TestLoadedTemplatesReachTheUIMetadata(t *testing.T) {
	c := clientWithTemplates(nil, templateWith("vat-check", "VAT registration check", oneCredentialDCQL()))

	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)

	require.Contains(t, reply.Presets, "VAT registration check")
	preset := reply.Presets["VAT registration check"]
	require.Len(t, preset.Credentials, 1)
	assert.Equal(t, "pid", preset.Credentials[0].ID)
	assert.Equal(t, "dc+sd-jwt", preset.Credentials[0].Format)
	assert.Equal(t, []string{"urn:eudi:pid:1"}, preset.Credentials[0].Meta.VCTValues)
	require.Len(t, preset.Credentials[0].Claims, 1)
	assert.Equal(t, claimpath.Keys("family_name"), preset.Credentials[0].Claims[0].Path)
}

// A template with no Name is still reachable: the id is what the operator
// wrote, and an unnamed button is better than a missing one.
func TestATemplateWithoutANameIsPublishedUnderItsID(t *testing.T) {
	c := clientWithTemplates(nil, templateWith("vat-check", "", oneCredentialDCQL()))
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)
	assert.Contains(t, reply.Presets, "vat-check")
}

// The ZK members the browser already reads back as the query's meta.
// Dropping them left an mso_mdoc_zk template producing a request
// UIInteraction then refused for a missing zk_system_type, and a
// circuit_zk template without its requested calculations.
func TestAZKTemplateKeepsTheMembersThePresetShapeCarries(t *testing.T) {
	dcql := oneCredentialDCQL()
	dcql.Credentials[0].Format = "mso_mdoc_zk"
	dcql.Credentials[0].Meta.ZKSystemType = []openid4vp.ZKSystemTypeSpec{{ID: "zk1", System: "longfellow-libzk-v1"}}
	dcql.Credentials[0].Meta.SourceFormat = "mso_mdoc"
	dcql.Credentials[0].Req = []openid4vp.ReqItem{{FnID: "age_over", Return: "age_over_18"}}

	c := clientWithTemplates(nil, templateWith("age", "Age check", dcql))
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)

	require.Contains(t, reply.Presets, "Age check")
	cred := reply.Presets["Age check"].Credentials[0]
	assert.Equal(t, "mso_mdoc", cred.Meta.SourceFormat, "a ZK request without its source format is not the request the template names")
	require.Len(t, cred.Meta.ZKSystemType, 1, "UIInteraction refuses a ZK request carrying no zk_system_type")
	assert.Equal(t, "longfellow-libzk-v1", cred.Meta.ZKSystemType[0].System)
	require.Len(t, cred.Req, 1, "a circuit_zk template without _req has lost what it asks to be calculated")
	assert.Equal(t, "age_over_18", cred.Req[0].Return)
}

// Every member of the query types that UIPresetCredential has nowhere to
// put. Publishing a template anyway would ask for MORE than it says: a
// claim_sets alternative becomes a request for every claim, a claim value
// stops constraining anything, a trusted authority stops restricting who
// may have issued the credential.
func TestATemplateCarryingWhatThePresetCannotIsNotPublished(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(*openid4vp.DCQL)
	}{
		{"credential_sets", func(d *openid4vp.DCQL) {
			d.CredentialSets = []openid4vp.CredentialSetQuery{{Options: [][]string{{"pid"}}}}
		}},
		{"claim_sets", func(d *openid4vp.DCQL) {
			d.Credentials[0].ClaimSet = [][]string{{"family_name"}}
		}},
		{"trusted_authorities", func(d *openid4vp.DCQL) {
			d.Credentials[0].TrustedAuthorities = []openid4vp.TrustedAuthority{{Type: "aki", Values: []string{"abc"}}}
		}},
		{"multiple", func(d *openid4vp.DCQL) {
			yes := true
			d.Credentials[0].Multiple = &yes
		}},
		{"require_cryptographic_holder_binding", func(d *openid4vp.DCQL) {
			no := false
			d.Credentials[0].RequireCryptographicHolderBinding = &no
		}},
		{"meta.schema_id_value", func(d *openid4vp.DCQL) {
			d.Credentials[0].Meta.SchemaIDValue = "https://example.test/schema"
		}},
		{"meta.ppid_context", func(d *openid4vp.DCQL) {
			d.Credentials[0].Meta.PPIDContext = "ctx"
		}},
		{"unrecognised members", func(d *openid4vp.DCQL) {
			d.Credentials[0].Extra = map[string]any{"future_member": true}
		}},
		{"a query kept in its original bytes", func(d *openid4vp.DCQL) {
			d.Credentials[0].Raw = []byte(`{"id":"pid"}`)
		}},
		{"claim values", func(d *openid4vp.DCQL) {
			d.Credentials[0].Claims[0].Values = []any{"SE"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dcql := oneCredentialDCQL()
			tc.break_(dcql)
			c := clientWithTemplates(nil, templateWith("t", "A template", dcql))
			reply := &UIMetadataReply{}
			c.addTemplatePresets(reply)
			assert.Empty(t, reply.Presets, "a template whose %s cannot be published must be omitted, not flattened", tc.name)
		})
	}
}

// The operator's own preset keeps its name: replacing it would change what
// a familiar button does.
func TestAConfiguredPresetIsNotOverwrittenByATemplate(t *testing.T) {
	c := clientWithTemplates(nil, templateWith("vat-check", "Shared name", oneCredentialDCQL()))
	configured := &UIPreset{Label: "Shared name", Category: "operator"}
	reply := &UIMetadataReply{Presets: map[string]*UIPreset{"Shared name": configured}}
	c.addTemplatePresets(reply)
	assert.Same(t, configured, reply.Presets["Shared name"])
	assert.Equal(t, "operator", reply.Presets["Shared name"].Category)
}

// A preset the loop above dropped - none of its credentials requestable -
// is still the operator's name. Checking only what reached reply.Presets
// let a template step into that gap and answer to a name the operator gave
// something else.
func TestATemplateDoesNotTakeTheNameOfAPresetThatWasItselfDropped(t *testing.T) {
	c := clientWithTemplates([]string{"Shared name"}, templateWith("vat-check", "Shared name", oneCredentialDCQL()))
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)
	assert.Empty(t, reply.Presets, "the configured preset was omitted for its own reasons; its name is not free")
}

// A template carrying no credential query would ask the wallet for nothing.
func TestAnEmptyTemplateIsNotPublished(t *testing.T) {
	c := clientWithTemplates(nil,
		templateWith("empty", "Empty", &openid4vp.DCQL{}),
		templateWith("nil-dcql", "Nil", nil),
		nil,
	)
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)
	assert.Empty(t, reply.Presets)
}
