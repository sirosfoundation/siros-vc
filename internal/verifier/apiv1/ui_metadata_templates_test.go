package apiv1

import (
	"testing"

	"github.com/SUNET/vc/pkg/claimpath"
	"github.com/SUNET/vc/pkg/configuration"
	"github.com/SUNET/vc/pkg/logger"
	"github.com/SUNET/vc/pkg/openid4vp"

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

// The templates a deployment curates are the only thing the UI's
// preconfigured section can offer when verifier.presets is unset. They were
// loaded and then dropped, so the list was always empty (#64).
func TestLoadedTemplatesReachTheUIMetadata(t *testing.T) {
	c := &Client{log: logger.NewSimple("test")}
	c.presentationTemplates = []*configuration.PresentationRequestTemplate{
		templateWith("vat-check", "VAT registration check", oneCredentialDCQL()),
	}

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
	c := &Client{log: logger.NewSimple("test")}
	c.presentationTemplates = []*configuration.PresentationRequestTemplate{
		templateWith("vat-check", "", oneCredentialDCQL()),
	}
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)
	assert.Contains(t, reply.Presets, "vat-check")
}

// credential_sets constrains WHICH of the requested credentials satisfy the
// request, and UIPreset cannot carry it. Publishing the template anyway
// would render it as a request for all of them - a button that asks for
// more than the template says.
func TestATemplateUsingCredentialSetsIsNotPublished(t *testing.T) {
	dcql := oneCredentialDCQL()
	dcql.CredentialSets = []openid4vp.CredentialSetQuery{{Options: [][]string{{"pid"}}}}
	c := &Client{log: logger.NewSimple("test")}
	c.presentationTemplates = []*configuration.PresentationRequestTemplate{
		templateWith("vat-check", "VAT registration check", dcql),
	}
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)
	assert.Empty(t, reply.Presets, "a template whose constraints cannot be published must be omitted, not flattened")
}

// The operator's own preset keeps its name: replacing it would change what
// a familiar button does.
func TestAConfiguredPresetIsNotOverwrittenByATemplate(t *testing.T) {
	c := &Client{log: logger.NewSimple("test")}
	c.presentationTemplates = []*configuration.PresentationRequestTemplate{
		templateWith("vat-check", "Shared name", oneCredentialDCQL()),
	}
	configured := &UIPreset{Label: "Shared name", Category: "operator"}
	reply := &UIMetadataReply{Presets: map[string]*UIPreset{"Shared name": configured}}
	c.addTemplatePresets(reply)
	assert.Same(t, configured, reply.Presets["Shared name"])
	assert.Equal(t, "operator", reply.Presets["Shared name"].Category)
}

// A template carrying no credential query would ask the wallet for nothing.
func TestAnEmptyTemplateIsNotPublished(t *testing.T) {
	c := &Client{log: logger.NewSimple("test")}
	c.presentationTemplates = []*configuration.PresentationRequestTemplate{
		templateWith("empty", "Empty", &openid4vp.DCQL{}),
		templateWith("nil-dcql", "Nil", nil),
		nil,
	}
	reply := &UIMetadataReply{}
	c.addTemplatePresets(reply)
	assert.Empty(t, reply.Presets)
}
