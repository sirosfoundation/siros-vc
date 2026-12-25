package apiv1

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/cache"
	"github.com/sirosfoundation/siros-vc/pkg/claimpath"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/sirosfoundation/siros-vc/pkg/sdjwtvc"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// UICredentialInfo is a sanitized view of a credential for the UI.
type UICredentialInfo struct {
	Format string `json:"format"`
	// VCT is the credential's own type identifier - the value
	// BuildCredentialWithSigner embeds as the credential's "vct" claim. Kept
	// as the single display identifier for the UI's credential picker.
	VCT string `json:"vct"`
	// VCTValues is the credential's canonical vct as a single-element list,
	// for DCQL meta.vct_values. ResolveVCTUrls yields exactly one identifier
	// per VCTM -- the file's own vct when present (URN or foreign URL), or
	// the apigw hosting URL when a local file left vct empty -- so the list
	// carries at most one value.
	// omitempty: mso_mdoc scopes get no list (they're identified by doctype,
	// not vct), so this drops the field entirely for them rather than
	// emitting a meaningless "vct_values": null.
	VCTValues []string `json:"vct_values,omitempty"`
	// TypeValues is the W3C equivalent: the type alternatives a wallet matches
	// an ldp_vc or vc+ld+json credential by, as expanded IRIs.
	//
	// Not jwt_vc_json: DCQLMetaQuery, constraintFamily and the JS builder all
	// refuse it, because nothing issues it and a compact JWT-VC reads as
	// SD-JWT here - so such a scope is dropped and never reaches this struct.
	//
	// From credential_type_values, not credential_types. Empty for other
	// formats and for a W3C scope whose configured alternatives narrow
	// nothing - see DCQLMetaQuery for why those are refused, not sent.
	TypeValues [][]string                              `json:"type_values,omitempty"`
	Attributes map[string]map[string]claimpath.Pointer `json:"attributes"`
}

// UIPreset is a verification preset served to the UI.
type UIPreset struct {
	Label string `json:"label"`
	// Category groups this preset with every other preset sharing the same
	// string, for progressive/grouped rendering - empty for an uncategorized
	// preset. See model.PresetDefinition.Category.
	Category string `json:"category,omitempty"`
	// Order is this preset's position within its Category (ascending; ties,
	// including the default 0, broken alphabetically by Label client-side).
	Order int `json:"order"`
	// Featured presets are shown immediately rather than behind the
	// progressive-disclosure grouping. See model.PresetDefinition.Featured.
	Featured    bool                 `json:"featured"`
	Credentials []UIPresetCredential `json:"credentials"`
}

// UIPresetCredential is a credential query within a preset.
type UIPresetCredential struct {
	ID     string          `json:"id"`
	Format string          `json:"format"`
	Meta   UIPresetMeta    `json:"meta"`
	Claims []UIPresetClaim `json:"claims,omitempty"`
	// Req is the circuit_zk format's requested calculations, from the
	// preset's VerificationPresetScope.Req.
	//
	// It has to reach the browser. The picker builds the DCQL query here
	// and posts it back, so a req that stayed server-side would leave the
	// UI sending a circuit_zk query that asks for nothing - and such a
	// query discloses nothing either, so the wallet would have no reason
	// to return anything at all.
	Req         []openid4vp.ReqItem         `json:"req,omitempty"`
	Validations []openid4vp.ClaimValidation `json:"validations,omitempty"`
}

// UIPresetMeta holds credential metadata for the preset.
//
// Which field applies depends on the credential's format (OpenID4VP 1.0
// 6.4.1): vct_values for sd-jwt credentials, doctype_value for mso_mdoc.
// They are mutually exclusive, hence omitempty on both - sending an empty
// vct_values alongside a doctype, or vice versa, is a malformed query.
type UIPresetMeta struct {
	VCTValues []string `json:"vct_values,omitempty"`
	// DoctypeValue is set for mdoc/ZK-mdoc scopes (openid4vp.MetaQuery's
	// mdoc-format field) - mirrors UICredentialInfo.VCT's mdoc branch.
	DoctypeValue string `json:"doctype_value,omitempty"`
	// TypeValues is the W3C formats' constraint, from credential_type_values
	// (expanded IRIs) - not the credential_types the issuer metadata uses.
	TypeValues [][]string `json:"type_values,omitempty"`
	// ZKSystemType is set when the preset's VerificationPresetScope
	// overrides it - see that type's own doc comment.
	ZKSystemType []openid4vp.ZKSystemTypeSpec `json:"zk_system_type,omitempty"`
	// SourceFormat is meta.source_format, set for circuit_zk scopes from
	// VerificationPresetScope.SourceFormat. It has to reach the browser, which
	// posts this meta back as the query's meta.
	SourceFormat string `json:"source_format,omitempty"`
}

// UIPresetClaim is a claim path within a preset credential.
type UIPresetClaim struct {
	Path claimpath.Pointer `json:"path"`
}

type UIMetadataReply struct {
	Credentials      map[string]*UICredentialInfo `json:"credentials"`
	SupportedWallets map[string]string            `json:"supported_wallets"`
	Presets          map[string]*UIPreset         `json:"presets,omitempty"`
	// PresetCategoryOrder lists every distinct non-empty Category found
	// across Presets, in display order - lowest-Order preset within the
	// category first, ties broken alphabetically by category name. JSON map
	// keys always serialize alphabetically (encoding/json), so this is the
	// only way an operator's intended category ordering (via
	// PresetDefinition.Order) survives onto the wire; the UI groups/orders
	// preset buttons by this list rather than alphabetizing category names
	// itself. Excludes the empty/uncategorized group, which the UI always
	// renders last under its own generic heading.
	PresetCategoryOrder []string `json:"preset_category_order,omitempty"`
	// DCAPIEnabled mirrors verifier.digital_credentials.enable, so the UI only
	// attempts the native W3C Digital Credentials API when an operator has
	// opted in, rather than always trying it regardless of server config.
	DCAPIEnabled bool `json:"dc_api_enabled"`
	// DCAPIAutoAttempt mirrors verifier.digital_credentials.auto_attempt -
	// see that field's own doc comment for why this is separate from
	// DCAPIEnabled (an OS-level DC API matcher rejection can pre-empt any
	// application code, with no clean fallback to catch).
	DCAPIAutoAttempt bool `json:"dc_api_auto_attempt"`
}

// validZKSystemTypes reports whether specs satisfy what
// openid4vp.validateMsoMdocZkQuery requires of a ZK-mdoc request.
func validZKSystemTypes(specs []openid4vp.ZKSystemTypeSpec) bool {
	if len(specs) == 0 {
		return false
	}
	for _, spec := range specs {
		if spec.ID == "" || spec.System == "" {
			return false
		}
	}
	return true
}

// constraintFamily names the DCQL meta field a format is matched by, or "" for
// a format this repo cannot build a constraint for.
//
// Every format is named: treating an unknown one as SD-JWT would let a preset
// override a scope to a W3C identifier while keeping vct_values.
func constraintFamily(format string) string {
	switch format {
	// circuit_zk is matched on doctype_value too (the nym_auth rulebook's
	// own examples carry one), so an mdoc scope can be requested as a
	// circuit proof over the same document.
	case openid4vp.FormatMsoMdoc, openid4vp.FormatMsoMdocZk, openid4vp.FormatZkpReq:
		return "doctype"
	// Not jwt_vc_json: DCQLMetaQuery refuses it, so calling it family-
	// compatible here would approve an override the query builder then drops.
	// The two have to agree on what is requestable.
	case openid4vp.FormatLdpVCDCQL, openid4vp.FormatVCLDJSON:
		return "types"
	case openid4vp.FormatSDJWTVC, "vc+sd-jwt", "":
		return "vct"
	default:
		return ""
	}
}

// sameConstraintFamily reports whether two formats are matched by the same DCQL
// meta field. An unknown format on either side is never a match.
func sameConstraintFamily(configured, override string) bool {
	family := constraintFamily(configured)
	return family != "" && family == constraintFamily(override)
}

// uiDefaultLocale is the locale bucket presentation-definition.js reads
// attributes from, and the one every shipped VCTM and MDDL populates.
const uiDefaultLocale = "en-US"

func (c *Client) UIMetadata(ctx context.Context) (*UIMetadataReply, error) {
	reply := &UIMetadataReply{
		Credentials:      make(map[string]*UICredentialInfo),
		SupportedWallets: c.cfg.Verifier.SupportedWallets,
		DCAPIEnabled:     c.cfg.Verifier.DigitalCredentials.Enable,
		DCAPIAutoAttempt: model.BoolVal(c.cfg.Verifier.DigitalCredentials.AutoAttempt, true),
	}

	for scope, constructor := range c.cfg.Common.CredentialMetadata {
		// A present key can hold a nil value, and Format is a direct field
		// read, so this panicked on a config that merely parses. An error, not
		// a skip like the unconstrainable case below: a malformed entry is a
		// config to fix, not a credential we cannot ask for.
		if constructor == nil {
			return nil, fmt.Errorf("credential_metadata entry %q is empty", scope)
		}
		// Attributes is a required, non-nullable record in the UI's schema and
		// a nil Go map marshals to null, which fails metadataResponseSchema
		// and takes the whole picker down rather than just this credential.
		// A scope whose metadata document never loaded - a registry-backed
		// mdoc with the registry disabled, say - has no attributes at all.
		//
		// The locale bucket has to exist too: the picker reads
		// attributes["en-US"] unconditionally, so an empty outer map parses
		// and then throws when the credential is selected.
		attributes := constructor.GetAttributes()
		if len(attributes) == 0 {
			attributes = map[string]map[string]claimpath.Pointer{uiDefaultLocale: {}}
		}
		info := &UICredentialInfo{
			Format:     constructor.Format,
			Attributes: attributes,
		}
		// VCTM.VCT is the credential's canonical identifier: ResolveVCTUrls
		// preserves the file's own value (URN, foreign URL, or otherwise) and
		// only back-fills to the hosting URL when a local file left vct empty,
		// so it matches both the credential body's vct claim and the issuer
		// metadata's advertised vct. VCTURL is a defensive fallback for a
		// scope without a loaded VCTM; mso_mdoc scopes have no vct and use
		// their doctype as the closest equivalent identifier.
		if vctm := constructor.GetVCTM(); vctm != nil && vctm.VCT != "" {
			info.VCT = vctm.VCT
		} else if v := constructor.GetVCTURL(); v != "" {
			info.VCT = v
		} else if mddl := constructor.GetMDDL(); mddl != nil {
			info.VCT = mddl.DocType
		}
		// Format-aware, like the DCQL builders: vct_values for SD-JWT,
		// doctype_value for mdoc, type_values for a W3C scope that configures
		// credential_type_values. An unconstrainable scope is left out of the
		// picker rather than offered and then refused.
		mq, ok := constructor.DCQLMetaQuery()
		if !ok {
			c.log.Error(nil, "credential omitted from the verifier UI: no usable DCQL meta constraint for scope",
				"scope", scope, "format", c.cfg.GetFormatForScope(scope))
			continue
		}
		// Empty for mdoc, which is constrained by its doctype instead;
		// omitempty then drops the field.
		info.VCTValues = mq.VCTValues
		info.TypeValues = mq.TypeValues
		// The JS sends info.VCT as meta.doctype_value, so it must match what
		// the server-side builders use. The chain above never reads the
		// configured Doctype, leaving a registry-backed scope empty.
		if mq.DoctypeValue != "" {
			info.VCT = mq.DoctypeValue
		}
		reply.Credentials[scope] = info
	}

	// Convert config presets to UI presets, resolving VCT values from credential metadata
	if len(c.cfg.Verifier.Presets) > 0 {
		reply.Presets = make(map[string]*UIPreset, len(c.cfg.Verifier.Presets))
		presetLabels := make([]string, 0, len(c.cfg.Verifier.Presets))
		for label := range c.cfg.Verifier.Presets {
			presetLabels = append(presetLabels, label)
		}
		sort.Strings(presetLabels)
		// Lowest Order seen so far for each non-empty Category, used below
		// to derive PresetCategoryOrder - the wire's only carrier of an
		// operator's intended category ordering (see that field's own doc
		// comment for why a plain map can't do this).
		categoryMinOrder := make(map[string]int)
		for _, label := range presetLabels {
			def := c.cfg.Verifier.Presets[label]
			if def.Category == "" {
				continue
			}
			if existing, ok := categoryMinOrder[def.Category]; !ok || def.Order < existing {
				categoryMinOrder[def.Category] = def.Order
			}
		}
		categories := make([]string, 0, len(categoryMinOrder))
		for category := range categoryMinOrder {
			categories = append(categories, category)
		}
		sort.Slice(categories, func(i, j int) bool {
			if categoryMinOrder[categories[i]] != categoryMinOrder[categories[j]] {
				return categoryMinOrder[categories[i]] < categoryMinOrder[categories[j]]
			}
			return categories[i] < categories[j]
		})
		reply.PresetCategoryOrder = categories

		for _, label := range presetLabels {
			def := c.cfg.Verifier.Presets[label]
			preset := def.Credentials
			uiPreset := &UIPreset{
				Label:       label,
				Category:    def.Category,
				Order:       def.Order,
				Featured:    model.BoolVal(def.Featured, false),
				Credentials: make([]UIPresetCredential, 0, len(preset)),
			}
			// Set when a credential cannot be requested in a way that
			// would change what the preset ASKS FOR rather than merely
			// which of several credentials it collects. A preset is a
			// named request: publishing "PID + Pseudonym" as PID-only
			// gives an operator a button that silently does something
			// else, which is worse than no button.
			abandonPreset := false

			scopeKeys := make([]string, 0, len(preset))
			for scope := range preset {
				scopeKeys = append(scopeKeys, scope)
			}
			sort.Strings(scopeKeys)
			for _, scope := range scopeKeys {
				scopeCfg := preset[scope]
				meta := c.cfg.Common.CredentialMetadata[scope]
				if meta == nil {
					return nil, fmt.Errorf("preset %q references scope %q which has no entry in credential_metadata", label, scope)
				}

				uiCred := UIPresetCredential{
					ID: scope,
				}

				// By FORMAT, not by which document is loaded: keying off "has
				// an MDDL" gave a registry-backed mdoc scope an empty
				// vct_values and no doctype, matching nothing.
				if meta != nil {
					uiCred.Format = meta.Format
					mq, ok := meta.DCQLMetaQuery()
					if !ok {
						// Drop it, like the picker loop: failing here would
						// hide every usable credential and preset.
						c.log.Error(nil, "credential omitted from a verifier UI preset: no usable DCQL meta constraint for scope",
							"preset", label, "scope", scope, "format", c.cfg.GetFormatForScope(scope))
						continue
					}
					uiCred.Meta.DoctypeValue = mq.DoctypeValue
					uiCred.Meta.VCTValues = mq.VCTValues
					uiCred.Meta.TypeValues = mq.TypeValues
				}

				// A preset's Format/ZKSystemType override lets a plain
				// mso_mdoc scope be requested as mso_mdoc_zk instead.
				//
				// The override must keep the credential's constraint family -
				// mdoc matches on doctype_value, SD-JWT on vct_values, W3C on
				// type_values - since the meta above was resolved from the
				// configured format. Crossing families pairs a format with a
				// constraint it does not use, which no wallet can match.
				if scopeCfg != nil && scopeCfg.Format != "" {
					if !sameConstraintFamily(meta.Format, scopeCfg.Format) {
						c.log.Error(nil, "credential omitted from a verifier UI preset: format override changes the DCQL constraint",
							"preset", label, "scope", scope, "configured", meta.Format, "override", scopeCfg.Format)
						continue
					}
					// The ZK format needs more than the doctype its family
					// shares: validateMsoMdocZkQuery requires a non-empty
					// zk_system_type whose entries each carry id and system.
					// Copying the override blind published a preset the
					// server's own validator rejects at request time.
					if scopeCfg.Format == openid4vp.FormatMsoMdocZk && !validZKSystemTypes(scopeCfg.ZKSystemType) {
						c.log.Error(nil, "credential omitted from a verifier UI preset: zk format override without usable zk_system_type",
							"preset", label, "scope", scope)
						continue
					}
					// Same shape of defect for circuit_zk, from the other
					// direction: the query discloses nothing, so every value
					// it yields is named in req. With req empty the preset
					// publishes a button that asks a wallet for nothing and
					// gets nothing back - which looks like a wallet fault
					// and is not one.
					if scopeCfg.Format == openid4vp.FormatZkpReq && len(scopeCfg.Req) == 0 {
						c.log.Error(nil, "preset omitted from the verifier UI: a circuit_zk credential has no req",
							"preset", label, "scope", scope)
						abandonPreset = true
						break
					}
					// req crosses the browser, where every number is a
					// float64. A param that cannot survive that is a proof
					// input the wallet would compute over a DIFFERENT value
					// than the one configured - and the only symptom is two
					// systems disagreeing about who someone is, with nothing
					// malformed to point at. Refused here, where the
					// operator can still fix it.
					// A circuit_zk query is answered with a PROOF, and
					// which circuits a verifier will accept one from lives
					// in client_metadata.vp_formats_supported.circuit_zk -
					// nowhere else. vpFormatsOrDefault's default names
					// only dc+sd-jwt and mso_mdoc, so a deployment that
					// never configured preferred_vp_formats would publish
					// this preset and then send the query alongside
					// metadata declaring no support for its format at all.
					//
					// No default is invented here. The circuit filter
					// names proof systems and circuit identifiers that are
					// deployment-specific, and guessing one would pin this
					// verifier to whichever implementation happened to be
					// in front of me. An empty circuit_zk object is a
					// perfectly good answer - the shared vectors read a
					// missing filter as "any circuit" - but it has to be
					// the operator's answer.
					if scopeCfg.Format == openid4vp.FormatZkpReq &&
						vpFormatsOrDefault(c.cfg.Verifier.PreferredVPFormats).ZkpReq == nil {
						c.log.Error(nil, "preset omitted from the verifier UI: circuit_zk is not advertised in verifier.preferred_vp_formats, so a wallet would be asked for a proof the request declares no support for",
							"preset", label, "scope", scope)
						abandonPreset = true
						break
					}
					if err := reqSurvivesTheBrowser(scopeCfg.Req); err != nil {
						c.log.Error(err, "preset omitted from the verifier UI: a req param cannot survive the browser's JSON round trip",
							"preset", label, "scope", scope)
						abandonPreset = true
						break
					}
					uiCred.Format = scopeCfg.Format
					uiCred.Meta.ZKSystemType = scopeCfg.ZKSystemType
					uiCred.Req = scopeCfg.Req
					if scopeCfg.Format == openid4vp.FormatZkpReq {
						uiCred.Meta.SourceFormat = scopeCfg.SourceFormat
					}
				}

				// scopeCfg may be nil (scope with no overrides)
				if scopeCfg != nil {
					uiCred.Validations = scopeCfg.Validations
				}

				// A circuit_zk query carries no claims at all - it discloses
				// nothing, and req says what it computes. Falling through to
				// the VCTM list would attach every claim in the document to
				// a query whose whole point is to reveal none of them, and
				// an operator's explicit claims on such a scope are a
				// configuration mistake worth not silently honouring.
				if uiCred.Format != openid4vp.FormatZkpReq {
					uiCred.Claims = presetClaims(scopeCfg, meta)
				}
				uiPreset.Credentials = append(uiPreset.Credentials, uiCred)
			}
			// A preset whose circuit_zk credential could not be requested
			// is not published at all, even when its other credentials
			// could be. The pseudonym IS what such a preset asks for, so
			// publishing the rest under the same label is a different
			// request wearing the configured one's name - and the
			// configuration reference says the preset is omitted.
			//
			// Deliberately unlike the format-family and zk_system_type
			// drops above, which remove one credential of several that
			// each stand on their own.
			if abandonPreset {
				continue
			}
			// An all-dropped preset would ask the wallet for nothing.
			if len(uiPreset.Credentials) == 0 {
				c.log.Error(nil, "preset omitted from the verifier UI: none of its credentials can be requested", "preset", label)
				continue
			}
			reply.Presets[label] = uiPreset
		}
	}

	c.addTemplatePresets(reply)

	return reply, nil
}

// addTemplatePresets publishes the templates loaded from
// presentation_requests_dir alongside the configured presets.
//
// Both answer the same question - which preconfigured requests does this
// deployment offer - and the UI renders one section for it. Until now only
// verifier.presets reached that section, so a deployment that curated its
// requests as template files saw an empty list however many it had loaded,
// and the only interface advertising them showed none (#64).
//
// A template is published whole or not at all, for the reason the preset
// loop above gives: a named request that asks for less than its name says
// is worse than no button. That rule is enforced by
// unrepresentableInPreset, which FAILS CLOSED - it names what it cannot
// carry rather than publishing a quietly narrower request.
func (c *Client) addTemplatePresets(reply *UIMetadataReply) {
	for _, t := range c.presentationTemplates {
		if t == nil || t.DCQLQuery == nil || len(t.DCQLQuery.Credentials) == 0 {
			continue
		}
		label := t.Name
		if label == "" {
			label = t.ID
		}

		// A configured preset wins: it is the operator's own wording for
		// that name, and silently replacing it would change what a
		// familiar button does. Checked against the CONFIGURATION, not
		// just against what reached reply.Presets - a preset the loop
		// above dropped (none of its credentials requestable) is still
		// the operator's, and a template must not take its name by
		// stepping into the gap.
		_, configured := c.cfg.Verifier.Presets[label]
		if _, published := reply.Presets[label]; configured || published {
			c.log.Info("presentation request template omitted from the verifier UI: a configured preset already uses its name",
				"template", t.ID, "name", label)
			continue
		}

		if missing := unrepresentableInPreset(t.DCQLQuery); missing != "" {
			c.log.Info("presentation request template omitted from the verifier UI: the preset shape cannot carry part of its query",
				"template", t.ID, "unrepresentable", missing)
			continue
		}

		creds := make([]UIPresetCredential, 0, len(t.DCQLQuery.Credentials))
		for _, q := range t.DCQLQuery.Credentials {
			cred := UIPresetCredential{
				ID:     q.ID,
				Format: q.Format,
				Meta: UIPresetMeta{
					VCTValues:    q.Meta.VCTValues,
					TypeValues:   q.Meta.TypeValues,
					DoctypeValue: q.Meta.DoctypeValue,
					// The ZK members the browser already reads back as
					// the query's meta. Dropping them left an
					// mso_mdoc_zk template producing a request
					// UIInteraction then refused for a missing
					// zk_system_type.
					ZKSystemType: q.Meta.ZKSystemType,
					SourceFormat: q.Meta.SourceFormat,
				},
				// A circuit_zk template's requested calculations.
				Req: q.Req,
			}
			for _, claim := range q.Claims {
				cred.Claims = append(cred.Claims, UIPresetClaim{Path: claim.Path})
			}
			creds = append(creds, cred)
		}

		if reply.Presets == nil {
			reply.Presets = make(map[string]*UIPreset, len(c.presentationTemplates))
		}
		reply.Presets[label] = &UIPreset{
			Label:       label,
			Credentials: creds,
		}
	}
}

// unrepresentableInPreset names the first part of a DCQL query that
// UIPreset cannot carry, or "" when the whole query fits.
//
// It is an ALLOWLIST by construction: every member of CredentialQuery,
// MetaQuery and ClaimQuery that UIPresetCredential has nowhere to put is
// listed here, so a member added to the query types later is caught the
// moment someone writes a template using it - the check does not silently
// widen the way a blocklist of one field did.
//
// The alternative to refusing is worse than an absent button. The browser
// rebuilds the request from what it is given, so a dropped constraint is
// not a cosmetic loss: claim_sets alternatives become a request for every
// claim at once, claim values stop constraining anything, and trusted
// authorities stop restricting who may have issued the credential. Each
// publishes a request that asks for MORE than the template says.
func unrepresentableInPreset(dcql *openid4vp.DCQL) string {
	// Constrains WHICH of the requested credentials satisfy the request;
	// published as a preset it would read as a request for all of them.
	if len(dcql.CredentialSets) > 0 {
		return "credential_sets"
	}
	for _, q := range dcql.Credentials {
		switch {
		case len(q.ClaimSet) > 0:
			return "claim_sets"
		case len(q.TrustedAuthorities) > 0:
			return "trusted_authorities"
		case q.Multiple != nil:
			return "multiple"
		case q.RequireCryptographicHolderBinding != nil:
			return "require_cryptographic_holder_binding"
		case q.Meta.SchemaIDValue != "":
			return "meta.schema_id_value"
		case q.Meta.PPIDContext != "":
			return "meta.ppid_context"
		case len(q.Extra) > 0:
			return "unrecognised query members"
		case len(q.Raw) > 0:
			// A raw query is emitted from its original bytes, so a
			// preset rebuilt from the decoded fields is not the same
			// request.
			return "a query kept in its original bytes"
		}
		for _, claim := range q.Claims {
			if len(claim.Values) > 0 {
				return "claim values"
			}
		}
	}
	return ""
}

type UIInteractionRequest struct {
	// swaggertype:"object" on the two fields below stops swag descending
	// into DCQL, which it cannot describe. ClaimQuery carries its wire
	// format through a custom marshaler behind json:"-", so the generated
	// schema is an empty object either way; and swag reads the
	// `dive,required` that applies to the ELEMENTS of credential_sets and
	// claim_sets as marking those fields themselves required, publishing
	// constraints that reject valid queries. An opaque object says less
	// and nothing false.

	// DCQLQuery is the query this presentation asks for, in the DCQL that
	// OpenID4VP specifies.
	DCQLQuery   *openid4vp.DCQL                        `json:"dcql_query" validate:"required" swaggertype:"object"`
	Validations map[string][]openid4vp.ClaimValidation `json:"validations,omitempty" validate:"omitempty,dive,dive" swaggertype:"object"`

	// SessionID is a reuse hint sourced ONLY from the request body (which
	// mirrors the tab-scoped sessionStorage value). The HTTP layer
	// deliberately does NOT populate it from the shared gin cookie
	// session, because that cookie is overwritten by any sibling tab and
	// would otherwise let a fresh tab inherit another tab's in-flight
	// authorization context. When this id names a still-valid,
	// still-unclaimed context with the same DCQL / validations, the
	// response returns that context's existing request_uri/QR so a
	// reload mid-flow does not orphan the wallet's outstanding scan.
	// Otherwise a fresh session id is minted and returned in the reply.
	SessionID string `json:"session_id,omitempty" validate:"omitempty,max=128,printascii"`

	// Payment, when set, makes this an EC TS12 payment SCA request: a
	// urn:eudi:sca:payment:1 transaction_data entry is added to the request
	// and the response is validated against it. Requires verifier.ts12.enable.
	// A payment is never served from a reused session: every payment request
	// is a new transaction.
	Payment *UIPaymentRequest `json:"payment,omitempty" validate:"omitempty"`
	// LoginRisk authorizes an action on a user account (TS12 section 4.3.2).
	LoginRisk *UILoginRiskRequest `json:"login_risk,omitempty" validate:"omitempty"`
}

type UIInteractionReply struct {
	// SessionID identifies the authorization context this reply belongs to.
	// Returned so the browser can address later POSTs (e.g. session-preference)
	// to the exact request it was created for, rather than relying on the
	// shared per-origin cookie session that any other tab can overwrite.
	SessionID string `json:"session_id"`

	// AuthorizationRequest is the request reached through request_uri: the QR
	// code, the same-device link, and the polyfill's redirect fallback. Its
	// response_mode is direct_post.jwt, because a wallet arriving this way
	// has no browser DC API call to answer inside.
	AuthorizationRequest string `json:"authorization_request"`
	QRCode               string `json:"qr_code"`

	// DCAPIAuthorizationRequest is the request for navigator.credentials.get,
	// carrying response_mode dc_api.jwt. Empty when the Digital Credentials
	// API is disabled.
	//
	// Two requests rather than one, because response_mode has to follow the
	// delivery channel: dc_api modes are defined only for a request handed to
	// the browser DC API, where the response returns inside that call and the
	// transcript binds to the calling origin. Serving one request object to
	// both channels - which is what this flow did - meant every wallet that
	// scanned the QR or followed the link got a mode it could not honour, and
	// only found out after the user had selected credentials and signed
	// (SUNET/vc#652).
	DCAPIAuthorizationRequest string `json:"dc_api_authorization_request,omitempty"`
	DCAPIRefusalToken         string `json:"dc_api_refusal_token,omitempty"`
}

// UIInteraction handles front-end interactions, replying with an Authorization Request that contains a Request URI and DCQL query, the latter for UI to show.
//
//	@Summary		UI interaction
//	@ID				ui-interaction
//	@Description	Starts a presentation from a caller-supplied DCQL query and returns the authorization request, a QR code, and the session id. The reply is data, so the caller renders the request on its own page. Note that this endpoint authenticates no client.
//	@Tags			verifier
//	@Accept			json
//	@Produce		json
//	@Success		200	{object}	UIInteractionReply		"Success"
//	@Param			req	body		UIInteractionRequest	true	" "
//	@Router			/ui/interaction [post]
func (c *Client) UIInteraction(ctx context.Context, req *UIInteractionRequest) (*UIInteractionReply, error) {
	// A request carrying no query at all, which is not merely invalid:
	// everything below dereferences it, so this PANICS without the
	// guard. The HTTP binding skips decoding a body of zero length
	// entirely - no decode, no validation, no error - so a caller that
	// sends an empty body arrives here with a zero-valued request and
	// gets a stack trace and a 500 where a 400 was owed.
	if req == nil || req.DCQLQuery == nil {
		return nil, invalidInteractionRequest("dcql_query is required")
	}

	c.log.Debug("uiInteraction", "dcql_query", req.DCQLQuery)

	// Augment BEFORE the reuse check: the stored request object was
	// augmented at creation, so the incoming query has to be brought to the
	// same shape before we can compare them for equality.
	c.augmentDCQLFromVCTM(req.DCQLQuery)

	if req.Payment != nil && req.LoginRisk != nil {
		return nil, invalidInteractionRequest("choose either payment or login_risk")
	}
	// Every TS12 request authorizes a fresh transaction.
	transaction := req.Payment != nil || req.LoginRisk != nil
	if transaction {
		req.SessionID = ""
	}
	if reply, ok, err := c.tryReuseInFlightSession(ctx, req); err != nil {
		return nil, err
	} else if ok {
		c.log.Debug("uiInteraction: reused in-flight session", "session_id", reply.SessionID)
		return reply, nil
	}

	nonce := uuid.NewString()
	state := uuid.NewString()
	requestObjectID := uuid.NewString()

	// Reuse declined: the hinted SessionID either was never valid or has
	// been retired. Mint a fresh id rather than resurrecting the hint under
	// a new (unrelated) authorization context, which would let a client
	// keep an old session_id alive past its forfeit/expiry/completion.
	sessionID := uuid.NewString()

	// The DCQL arrives from the caller with only validate:"required" behind
	// it, so nothing checked that its credential queries carry the constraint
	// their format needs. An empty meta is not a narrow request, it is no
	// request at all - DCQL reads it as matching every credential of that
	// format - and the verifier would happily sign and serve it.
	//
	// The outer list first: validate:"required" on the pointer is satisfied
	// by a non-nil DCQL whose Credentials slice is EMPTY, and the loop below
	// then validates nothing at all. Such a session is persisted with no
	// scopes, which makes every later "was this answered?" check vacuous -
	// verifyVC20ForOIDC in particular iterates the session's credential
	// scopes, finds none, and reports success for a response that answered
	// a request asking for nothing. Refused here, where the caller can still
	// be told what was wrong with its request.
	//
	// Both refusals here are STRUCTURED 400s. An unstructured error carries
	// no status, so the status is inferred from its text - and the text
	// contains a credential query id the caller chose. One named "token"
	// answers 401 instead of 400 and loses the description with it.
	if len(req.DCQLQuery.Credentials) == 0 {
		c.log.Error(nil, "rejected a UI interaction request whose DCQL asks for no credential at all")
		return nil, invalidInteraction(req.Payment != nil, "dcql_query must request at least one credential")
	}

	for _, credential := range req.DCQLQuery.Credentials {
		if err := openid4vp.ValidateCredentialQuery(credential); err != nil {
			c.log.Error(err, "rejected an invalid credential query from the UI interaction request", "credential_id", credential.ID, "format", credential.Format)
			return nil, invalidInteraction(req.Payment != nil, "credential query %q is invalid: %v", credential.ID, err)
		}
	}

	// The entries are encoded once, here, and these exact strings go into the
	// request object AND the session: OpenID4VP hashes the string as
	// received, so what we compare the wallet's hashes against must be the
	// bytes we sent, not a later re-encoding.
	var transactionData, transactionDataModes []string
	if transaction {
		transactionDataModes = c.issuedResponseModes()
		var err error
		transactionData, err = c.buildTransactionData(req)
		if err != nil {
			c.log.Error(err, "rejected a TS12 transaction request")
			return nil, err
		}
	}

	// Collect all credential IDs from DCQL query
	scopes := make([]string, 0, len(req.DCQLQuery.Credentials))
	for _, credential := range req.DCQLQuery.Credentials {
		scopes = append(scopes, credential.ID)
	}

	uiClientID, err := c.cfg.Verifier.VerifierClientID(c.pkiSigningCert)
	if err != nil {
		return nil, fmt.Errorf("failed to determine verifier client_id: %w", err)
	}

	authorizationContext := &cache.AuthorizationContext{
		SessionID: sessionID,
		Scopes:    scopes,
		// The query this session was built from, AFTER validation and VCTM
		// augmentation - the one actually sent to the wallet. Verification
		// compares the response against it: which format answers each scope,
		// which types were asked for, whether holder binding was required.
		// Without it here the request object cache is the only copy, and the
		// verification path cannot see what it is checking against.
		DCQLQuery:       req.DCQLQuery,
		TransactionData: transactionData,
		// What the request objects below are issued with, kept so the
		// response is checked against it and not against a later config.
		TransactionDataResponseModes: transactionDataModes,
		// The same rule for the zkp_req offer those objects carry in
		// client_metadata.vp_formats_supported - see circuitZkRequestFor.
		OfferedZkpReqSystemIDs:    c.offeredZkpReqSystemIDs(),
		OfferedZkpReqProofSystems: c.offeredZkpReqProofSystems(),
		Code:                      "",
		RequestURI:                "",
		WalletURI:                 "",
		Forfeited:                 false,
		State:                     state,
		ClientID:                  uiClientID,
		// How long the user has to complete the presentation.
		//
		// This was 0, and isSessionActive reads 0 as "never expires" - so
		// the standalone verification session had no deadline of its own
		// and lived until the auth-context cache evicted it. The key for
		// this, openid4vp.presentation_timeout, was read nowhere in the
		// codebase (SUNET/vc#756).
		ExpiresAt:           time.Now().Add(c.cfg.Verifier.Inbound.OpenID4VP.GetPresentationTimeout()).Unix(),
		CodeChallenge:       "",
		CodeChallengeMethod: "",
		Consent:             false,
		AuthenticSource:     "",
		// Identity and Token are nil until wallet presents credentials
		Nonce: nonce,
		// What this session's request object advertises. The UI path has
		// no OIDC nonce to keep apart from the challenge, so Nonce and
		// RequestObjectNonce are the same value here - but the binding is
		// read from these two, so they are set explicitly rather than
		// inferred from the pair above.
		RequestObjectNonce:       nonce,
		RequestObjectClientID:    uiClientID,
		EphemeralEncryptionKeyID: uuid.NewString(),
		VerifierResponseCode:     "",
		RequestObjectID:          requestObjectID,
		Validations:              req.Validations,
	}

	_, ephemeralPublicJWK, err := c.ephemeralEncryptionKey(ctx, authorizationContext.EphemeralEncryptionKeyID)
	if err != nil {
		return nil, err
	}

	responseURI, err := url.JoinPath(c.cfg.Verifier.PublicURL, "verification", "direct_post")
	if err != nil {
		return nil, fmt.Errorf("failed to construct response URI: %w", err)
	}
	// Pinned on the session, like the zkp_req offer above: this exact
	// string goes into the request object below and into the mdoc
	// SessionTranscript the wallet builds its proof over, so verification
	// has to read back what was SENT rather than recompute it from a
	// configuration that may have moved.
	authorizationContext.ZkResponseURI = responseURI
	if c.cfg.Verifier.DigitalCredentials.Enable {
		authorizationContext.DCAPIRefusalToken = rand.Text()
	}
	// And the DC API channel's other half. An error here is not fatal:
	// the object below is only minted when the DC API is in play, and the
	// verification path falls back to the configuration and reports the
	// same problem there.
	if dcAPIOrigin, originErr := c.dcAPIOrigin(); originErr == nil {
		authorizationContext.ZkDCAPIOrigin = dcAPIOrigin
	}

	// direct_post.jwt: encrypted, cross-device-network delivery. Nothing is
	// conditional here any more - the mode follows the channel, and the DC
	// API object is minted separately below.
	//
	// The two cannot share one object: a wallet's DC API response builder
	// only encrypts for an EXACT response_mode match of "dc_api.jwt"
	// (OpenID4VP 1.0's DC API value - "direct_post.jwt" is not a DC API
	// response mode at all). The other (OIDC RP) flow resolves its mode in
	// Verifier.OIDCRelyingPartyResponseMode, which never returns a dc_api
	// mode, for the same reason seen from the other side.
	//
	// This object is the one reached through request_uri: the QR code, the
	// same-device link, and the polyfill's redirect fallback. It therefore
	// carries direct_post.jwt and never a dc_api mode - a wallet arriving
	// that way has no browser DC API call to answer inside. The DC API gets
	// its own object below, so the mode follows the delivery channel rather
	// than a config flag (SUNET/vc#652).
	//
	// That replaces a narrower fix: this used to serve one object whose mode
	// was dc_api.jwt whenever the DC API was enabled AND AutoAttempt was on,
	// which covered the AutoAttempt=false case and left the default one
	// broken, because the QR code and the link render the very same
	// request_uri the DC API call uses. The bug it was chasing is real and
	// confirmed live: go-wallet-backend's oid4vp.go refuses to submit a
	// dc_api.jwt-mode VP ("unsupported response_mode: dc_api.jwt"), correctly
	// - that mode is JWE-encrypted for navigator.credentials.get()'s own
	// response construction, not for a redirect or relay POST body.
	// Splitting the objects fixes it for both settings.
	//
	// Encrypted either way: this page's _submitDCAPIResponse and the
	// direct_post endpoint both handle the `response` JWE, and neither has
	// an unencrypted fallback, so DigitalCredentials.ResponseMode is still
	// not honoured here.
	requestObject := &openid4vp.RequestObject{
		ResponseURI:  responseURI,
		AUD:          "https://self-issued.me/v2",
		ISS:          uiClientID,
		ClientID:     authorizationContext.ClientID,
		ResponseType: "vp_token",
		ResponseMode: openid4vp.ResponseModeDirectPostJWT,
		State:        authorizationContext.State,
		Nonce:        authorizationContext.Nonce,
		ClientMetadata: &openid4vp.ClientMetadata{
			VPFormatsSupported: vpFormatsOrDefault(c.cfg.Verifier.PreferredVPFormats),
			JWKS: &openid4vp.Keys{
				Keys: []jwk.Key{ephemeralPublicJWK},
			},
			AuthorizationSignedResponseALG: "",
			// OpenID4VP 1.0 replaced authorization_encrypted_response_enc
			// with this array and closed client_metadata to a fixed set of
			// members, so the old pair is opt-in only - see OpenID4VPCompat.
			EncryptedResponseEncValuesSupported: []string{"A256GCM", "A128GCM"},
		},
		IAT:              time.Now().UTC().Unix(),
		RedirectURI:      "",
		Scope:            "",
		DCQLQuery:        req.DCQLQuery,
		TransactionData:  transactionData,
		RequestURIMethod: "",
		VerifierInfo:     c.registrationCertificate.VerifierInfo(),
	}

	// Off unless a deployment opts in - see OpenID4VPCompat.
	if c.cfg.SendLegacyJARMEncryptionParams() {
		requestObject.ClientMetadata.AuthorizationEncryptedResponseALG = "ECDH-ES"
		requestObject.ClientMetadata.AuthorizationEncryptedResponseENC = "A256GCM"
	}

	// The mode the wallet was actually told to use, taken FROM the
	// object rather than repeated as a constant, so the session and
	// the request cannot come to disagree.
	//
	// This is the REDIRECT object's mode. The DC API copy minted in
	// dcAPIAuthorizationRequest overrides it with dc_api.jwt, so one
	// session legitimately serves two modes - and what is recorded
	// here is the one the link and the QR code carry. The verification
	// path reads it only for a response that arrived over the redirect
	// channel; a DC API response is identified by its own flag and
	// never checked against this field.
	authorizationContext.ResponseMode = requestObject.ResponseMode

	if err := c.cacheService.AuthContext.Save(ctx, authorizationContext); err != nil {
		return nil, err
	}

	// cacheService.RequestObject is the HA-backed cache (Mongo-backed when
	// Common.HA is enabled, in-memory otherwise). Writing through this
	// cache - rather than the openid4vp package's own in-memory cache -
	// lets a wallet that reaches the request_uri on a different verifier
	// node from the one that minted it still resolve the request object.
	// SetNX (not Set) so a Mongo write failure fails the interaction loud
	// instead of returning a QR whose request object was never persisted;
	// the key is a fresh UUID so an unexpected collision is also an error.
	if ok, err := c.cacheService.RequestObject.SetNX(ctx, authorizationContext.RequestObjectID, requestObject); err != nil {
		return nil, fmt.Errorf("request_object persist: %w", err)
	} else if !ok {
		return nil, fmt.Errorf("request_object persist: unexpected id collision for %s", authorizationContext.RequestObjectID)
	}

	reply := &UIInteractionReply{
		SessionID: sessionID,
	}

	reply.AuthorizationRequest, err = requestObject.CreateAuthorizationRequestURI(ctx, c.cfg.Verifier.PublicURL, requestObjectID)
	if err != nil {
		return nil, err
	}

	reply.QRCode, err = openid4vp.GenerateQRV2(ctx, reply.AuthorizationRequest)
	if err != nil {
		return nil, err
	}

	if c.cfg.Verifier.DigitalCredentials.Enable {
		reply.DCAPIRefusalToken = authorizationContext.DCAPIRefusalToken
		reply.DCAPIAuthorizationRequest, err = c.dcAPIAuthorizationRequest(ctx, requestObject, authorizationContext)
		if err != nil {
			return nil, err
		}
	}

	return reply, nil
}

// tryReuseInFlightSession returns a UIInteractionReply built from the
// authorization context named by req.SessionID when the request is a
// reload of an already-live flow.
//
// "Reusable" means all of: the id resolves to a saved AuthorizationContext,
// nothing has consumed it yet (no Token, no Code, not Forfeited, not past
// ExpiresAt), the RequestObject the wallet is holding is still cached, and
// the caller is asking for the same DCQL query the context was created
// with. When any of that fails, the caller falls back to minting a fresh
// session - which is the pre-reuse behaviour and never worse than it.
//
// A cross-device reload otherwise orphans the wallet: the old
// AuthorizationContext still points at a browser session_id whose SSE
// listener has been torn down, so the wallet's direct_post never surfaces
// in the reloaded tab.
func (c *Client) tryReuseInFlightSession(ctx context.Context, req *UIInteractionRequest) (*UIInteractionReply, bool, error) {
	if req.SessionID == "" {
		return nil, false, nil
	}

	authCtx, err := c.cacheService.AuthContext.GetByID(ctx, req.SessionID)
	if err != nil {
		// A transient store error must not silently fall through to the
		// fresh-session branch - that would abandon the in-flight wallet
		// interaction with no way back. Only an authoritative "not here"
		// means "do not reuse"; anything else fails the request so the
		// caller (and the stored hint) can retry.
		if errors.Is(err, cache.ErrNoDocuments) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if authCtx == nil {
		return nil, false, nil
	}
	// A payment session belongs to its payment. Serving it to a request that
	// did not ask for one would present an old transaction as a new request.
	if len(authCtx.TransactionData) > 0 {
		return nil, false, nil
	}
	if !isReusableAuthContext(authCtx) {
		return nil, false, nil
	}

	requestObject, err := c.cacheService.RequestObject.GetErr(ctx, authCtx.RequestObjectID)
	if err != nil {
		if errors.Is(err, cache.ErrNoDocuments) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !sameDCQLQuery(req.DCQLQuery, requestObject.DCQLQuery) {
		return nil, false, nil
	}
	// Validations are enforced per presentation (handlers_verification.go
	// ValidateClaims), so a reload that silently keeps the old thresholds
	// while the UI believes it set new ones is a correctness bug. Comparing
	// by canonical JSON matches sameDCQLQuery - the stored and the incoming
	// value both reach a wallet / verifier through the same encoder.
	if !sameValidations(req.Validations, authCtx.Validations) {
		return nil, false, nil
	}

	reply := &UIInteractionReply{SessionID: authCtx.SessionID}

	reply.AuthorizationRequest, err = requestObject.CreateAuthorizationRequestURI(ctx, c.cfg.Verifier.PublicURL, authCtx.RequestObjectID)
	if err != nil {
		return nil, false, err
	}

	reply.QRCode, err = openid4vp.GenerateQRV2(ctx, reply.AuthorizationRequest)
	if err != nil {
		return nil, false, err
	}

	// A reload does not resume a native DC API call. Mint a new DC API
	// request each time so the in-tab attempt has a valid request_uri; the
	// existing entry (if any) times out on its own.
	if c.cfg.Verifier.DigitalCredentials.Enable {
		reply.DCAPIRefusalToken = authCtx.DCAPIRefusalToken
		reply.DCAPIAuthorizationRequest, err = c.dcAPIAuthorizationRequest(ctx, requestObject, authCtx)
		if err != nil {
			return nil, false, err
		}
	}

	return reply, true, nil
}

// dcAPIAuthorizationRequest builds the Digital Credentials API form of
// requestObject, persists it under a fresh id, and returns the
// authorization request URI the page passes to navigator.credentials.get.
//
// The DC API's object is the link channel's object, identical but for how
// the response is delivered: response_mode, response_uri (which a dc_api
// request does not carry at all) and expected_origins (which only it
// carries, and must, being signed). A copy rather than a second literal so
// the two cannot drift - everything the wallet checks (client_id, nonce,
// client_metadata, the DCQL query) has to be the same request seen through
// a different channel.
//
// One function because all three callers - the first interaction, a reload
// that reuses an in-flight session, and a resume - want exactly this, and
// the only thing that differed between their copies was how many values
// each returns on the way out.
func (c *Client) dcAPIAuthorizationRequest(ctx context.Context, requestObject *openid4vp.RequestObject, authCtx *cache.AuthorizationContext) (string, error) {
	// The SESSION's origin, not the configuration's. A reload and a
	// resume both mint a fresh DC API object, and deriving
	// expected_origins from the configuration each time meant a
	// public_url changed mid-session handed the wallet one origin while
	// verification read back the one the session was opened with - the
	// proof would be built over an origin this verifier would not accept,
	// which is the failure pinning it exists to prevent, arrived at from
	// the other side.
	dcAPIOrigin, err := c.dcAPIOriginFor(authCtx)
	if err != nil {
		return "", fmt.Errorf("dc_api request_object: %w", err)
	}
	dcAPIRequestObject := requestObject.WithDCAPIRequest(dcAPIOrigin)

	dcAPIRequestObjectID := uuid.NewString()
	if ok, err := c.cacheService.RequestObject.SetNX(ctx, dcAPIRequestObjectID, dcAPIRequestObject); err != nil {
		return "", fmt.Errorf("dc_api request_object persist: %w", err)
	} else if !ok {
		return "", fmt.Errorf("dc_api request_object persist: unexpected id collision for %s", dcAPIRequestObjectID)
	}

	return dcAPIRequestObject.CreateAuthorizationRequestURI(ctx, c.cfg.Verifier.PublicURL, dcAPIRequestObjectID)
}

// isReusableAuthContext reports whether the authorization context still
// represents a wallet interaction that has not been claimed by a wallet.
func isReusableAuthContext(authCtx *cache.AuthorizationContext) bool {
	if authCtx.Forfeited || authCtx.Code != "" || authCtx.Token != nil {
		return false
	}
	// VerifierResponseCode is written by VerificationDirectPost before the
	// one-shot SSE redirect is broadcast. A tab that reloads after the
	// broadcast is in flight would otherwise sit on a stream whose only
	// message has already been delivered - and the next read of the
	// cached credentials would still succeed, so the session has been
	// consumed in every sense that matters here.
	if authCtx.VerifierResponseCode != "" {
		return false
	}
	// A refused session has been answered too. Reusing one would hand a
	// fresh interaction the state and nonce the user already declined,
	// and the decline recorded on it would then describe a request
	// nobody made.
	if authSessionIsTerminal(authCtx) {
		return false
	}
	if authCtx.ExpiresAt != 0 && authCtx.ExpiresAt <= time.Now().Unix() {
		return false
	}
	return true
}

// IsActiveAuthSession reports whether sessionID names an authorization
// context the verifier currently tracks, and when that context's
// presentation deadline falls. Used by /ui/notify to refuse to open an SSE
// listener for an unknown id, which would otherwise let any
// unauthenticated caller inflate notify.Service's broadcaster map.
//
// (false, _, nil) means the lookup succeeded and the id is unknown
// (ErrNoDocuments), empty, or already past its deadline. A non-nil error
// means the authorization store itself failed; the HTTP endpoint surfaces
// that as a retryable 5xx so a transient Mongo/Redis error in HA does not
// get mis-reported as 404 and strand the EventSource reconciliation that
// would run on retry.
//
// An expired context reports inactive rather than active-with-a-past
// deadline, so a tab that reconnects after the deadline is refused
// outright instead of being handed a stream that exists only to tell it
// the session is over. A context that already reached an outcome is the
// exception twice over: it stays active past its deadline, and it reports
// NO deadline, because the tab is still owed the result and the stream is
// how it reconciles one it missed.
//
// expiresAt is the Unix second the session stops being usable, or 0 when
// it has no deadline - a context created before presentation_timeout was
// read, which is bounded only by cache eviction. The caller uses it to
// arm the expiry event, so "no deadline" must mean "do not arm", never
// "expire now".
func (c *Client) IsActiveAuthSession(ctx context.Context, sessionID string) (active bool, expiresAt int64, err error) {
	if sessionID == "" {
		return false, 0, nil
	}
	authCtx, err := c.cacheService.AuthContext.GetByID(ctx, sessionID)
	if err != nil {
		if errors.Is(err, cache.ErrNoDocuments) {
			return false, 0, nil
		}
		return false, 0, err
	}
	if authCtx == nil {
		return false, 0, nil
	}
	if authSessionIsTerminal(authCtx) {
		// No deadline for a session that is already over: the stream is
		// open so the tab can pick up the result it has not seen yet, and
		// arming the expiry here would close it immediately on a session
		// whose outcome is sitting there waiting to be read.
		return true, 0, nil
	}
	if sessionExpired(authCtx) {
		return false, 0, nil
	}
	return true, authCtx.ExpiresAt, nil
}

// CompletedResponseCode returns the VerifierResponseCode set on the
// authorization context named by sessionID, or "" when the session is
// unknown or still in flight. Used by /ui/resume so a verifier UI
// reloaded after the wallet has already answered can recover the
// response_code it never had a chance to receive over SSE.
//
// A nil error with "" means the lookup succeeded and the context is
// still pending (or genuinely absent). A non-nil error means the
// authorization store itself failed; the caller surfaces that so the
// client can retry instead of latching onto a bogus "pending" and
// never reconciling the lost completion.
func (c *Client) CompletedResponseCode(ctx context.Context, sessionID string) (string, error) {
	outcome, err := c.SessionOutcome(ctx, sessionID)
	if err != nil {
		return "", err
	}
	return outcome.ResponseCode, nil
}

// SessionOutcome is what a polling UI needs to stop polling: the
// response code of a completed session, or the error of a declined one.
//
// The two used to be one value, and only one of them existed. A wallet
// that answered with an Authorization Error Response - a user pressing
// "no", which OpenID4VP 1.0 section 8.5 calls access_denied - left the
// session with no response code and no other way to say so, and
// /ui/completion reports a missing response code as "pending". The UI
// then polled until the cache evicted the context, and the relying
// party never learned of a decision the user had already made.
type SessionOutcome struct {
	// ResponseCode is set when the wallet presented.
	ResponseCode string
	// Error and ErrorDescription are set when it refused. The
	// description is the wallet's own text and is shown to an operator,
	// never acted on.
	Error            string
	ErrorDescription string
}

// Declined reports whether the wallet answered with an error.
func (o SessionOutcome) Declined() bool { return o.Error != "" }

func (c *Client) SessionOutcome(ctx context.Context, sessionID string) (SessionOutcome, error) {
	if sessionID == "" {
		return SessionOutcome{}, nil
	}
	authCtx, err := c.cacheService.AuthContext.GetByID(ctx, sessionID)
	if err != nil {
		if errors.Is(err, cache.ErrNoDocuments) {
			return SessionOutcome{}, nil
		}
		return SessionOutcome{}, err
	}
	if authCtx == nil {
		return SessionOutcome{}, nil
	}
	return SessionOutcome{
		ResponseCode:     authCtx.VerifierResponseCode,
		Error:            authCtx.Error,
		ErrorDescription: authCtx.ErrorDescription,
	}, nil
}

// UIResumeStatus names the possible outcomes of a /ui/resume call.
type UIResumeStatus string

const (
	// UIResumeUnknown means sessionID names no live authorization context.
	UIResumeUnknown UIResumeStatus = "unknown"
	// UIResumePending means the wallet has not answered yet; the reply
	// carries the original QR code / authorization request so a reloaded
	// verifier UI can rebuild its QR screen without starting over.
	UIResumePending UIResumeStatus = "pending"
	// UIResumeComplete means the wallet has already answered; the reply
	// carries the response_code the SSE event would have delivered.
	UIResumeComplete UIResumeStatus = "complete"
	// UIResumeExpired means the auth context exists but its request object
	// has been evicted, so the QR / request_uri is no longer resolvable.
	UIResumeExpired UIResumeStatus = "expired"
	// UIResumeDeclined means the wallet refused: the user said no, and
	// there is nothing left to wait for.
	UIResumeDeclined UIResumeStatus = "declined"
)

// UIResumeReply carries one of three alternatives selected by Status:
// pending (QR state), complete (response_code), or unknown/expired (no
// payload). JSON omitempty leaves irrelevant fields off the wire so
// clients can discriminate by field presence as well as Status.
type UIResumeReply struct {
	Status UIResumeStatus `json:"status"`

	// Pending-only fields: same shape as UIInteractionReply so the client
	// can reuse its existing render path.
	SessionID                 string `json:"session_id,omitempty"`
	AuthorizationRequest      string `json:"authorization_request,omitempty"`
	QRCode                    string `json:"qr_code,omitempty"`
	DCAPIAuthorizationRequest string `json:"dc_api_authorization_request,omitempty"`
	// swaggertype:"object" for the reason UIInteractionRequest's own
	// fields carry it: swag reads the `dive,required` that applies to the
	// ELEMENTS of credential_sets and claim_sets as marking those fields
	// themselves required, so descending into DCQL here published a
	// schema that rejects a perfectly ordinary pending reply - one
	// without either member. An opaque object says less and nothing
	// false.
	DCQLQuery   *openid4vp.DCQL                        `json:"dcql_query,omitempty" swaggertype:"object"`
	Validations map[string][]openid4vp.ClaimValidation `json:"validations,omitempty" swaggertype:"object"`

	// Complete-only field.
	ResponseCode string `json:"response_code,omitempty"`

	// Declined-only fields.
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// UIResume reports whether the wallet interaction named by sessionID is
// still pending, already complete, expired, or unknown, and for pending
// sessions returns the QR state so a reloaded UI can rebuild its page.
// A fresh DC API request_uri is minted on each pending call for the same
// reason tryReuseInFlightSession does: a reload cannot resume a native
// navigator.credentials.get call, so the existing one is left to time out.
func (c *Client) UIResume(ctx context.Context, sessionID string) (*UIResumeReply, error) {
	if sessionID == "" {
		return &UIResumeReply{Status: UIResumeUnknown}, nil
	}
	authCtx, err := c.cacheService.AuthContext.GetByID(ctx, sessionID)
	if err != nil {
		if errors.Is(err, cache.ErrNoDocuments) {
			return &UIResumeReply{Status: UIResumeUnknown}, nil
		}
		return nil, err
	}
	if authCtx == nil {
		return &UIResumeReply{Status: UIResumeUnknown}, nil
	}
	if authCtx.VerifierResponseCode != "" {
		return &UIResumeReply{
			Status:       UIResumeComplete,
			ResponseCode: authCtx.VerifierResponseCode,
		}, nil
	}
	// A refusal is an outcome, so a reload must not rebuild the QR for
	// it. Without this a reloaded tab resumed "pending" with the
	// original QR for a request the user had already declined, and the
	// two endpoints disagreed: /ui/completion said declined while
	// /ui/resume offered the code again.
	if authCtx.Error != "" {
		return &UIResumeReply{
			Status:           UIResumeDeclined,
			Error:            authCtx.Error,
			ErrorDescription: authCtx.ErrorDescription,
		}, nil
	}
	// Past the presentation deadline there is nothing to resume. Checked
	// after the completed case, so a finished session still hands back its
	// response code, and before the request object, which outlives the
	// deadline by its own floor - without this, a resume reissued the dead
	// QR and minted a fresh DC API request_uri for a session the
	// direct-post handlers would then refuse.
	if sessionExpired(authCtx) {
		return &UIResumeReply{Status: UIResumeExpired}, nil
	}

	requestObject, err := c.cacheService.RequestObject.GetErr(ctx, authCtx.RequestObjectID)
	if err != nil {
		if errors.Is(err, cache.ErrNoDocuments) {
			return &UIResumeReply{Status: UIResumeExpired}, nil
		}
		return nil, err
	}

	// The DCQL query lives on the request object (UIInteraction never
	// writes it onto the AuthorizationContext), so reading authCtx here
	// returned nil and the resumed client lost its query. Use the request
	// object we already fetched above.
	reply := &UIResumeReply{
		Status:      UIResumePending,
		SessionID:   authCtx.SessionID,
		DCQLQuery:   requestObject.DCQLQuery,
		Validations: authCtx.Validations,
	}
	reply.AuthorizationRequest, err = requestObject.CreateAuthorizationRequestURI(ctx, c.cfg.Verifier.PublicURL, authCtx.RequestObjectID)
	if err != nil {
		return nil, err
	}
	reply.QRCode, err = openid4vp.GenerateQRV2(ctx, reply.AuthorizationRequest)
	if err != nil {
		return nil, err
	}
	// A payment session records the response modes it was issued with and the
	// response is checked against them, so a resume must not issue a variant
	// that was not among them (the DC API switched on since).
	dcAPIAllowed := len(authCtx.TransactionData) == 0 || slices.Contains(authCtx.TransactionDataResponseModes, openid4vp.ResponseModeDCAPIJWT)
	if c.cfg.Verifier.DigitalCredentials.Enable && dcAPIAllowed {
		reply.DCAPIAuthorizationRequest, err = c.dcAPIAuthorizationRequest(ctx, requestObject, authCtx)
		if err != nil {
			return nil, err
		}
	}
	return reply, nil
}

// sameDCQLQuery reports whether two DCQL queries are equivalent for the
// purposes of session reuse. Compared by canonical JSON: DCQL contains
// claims path pointers and interface{} values that reflect.DeepEqual would
// trip over, and the request object serializes through the same encoder before
// it ever reaches a wallet - so wire-shape equality is the right test.
func sameDCQLQuery(a, b *openid4vp.DCQL) bool {
	if a == nil || b == nil {
		return a == b
	}
	ja, err := json.Marshal(a)
	if err != nil {
		return false
	}
	jb, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ja, jb)
}

// sameValidations reports whether two claim-validation maps are
// equivalent for the purposes of session reuse. Both nil / both empty are
// equal; otherwise compared by JSON bytes - the shapes are declarative and
// go through the same encoder on save/load.
func sameValidations(a, b map[string][]openid4vp.ClaimValidation) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	ja, err := json.Marshal(a)
	if err != nil {
		return false
	}
	jb, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ja, jb)
}

// jwtRegisteredClaims are standard JWT/SD-JWT claims that should not appear in DCQL queries.
var jwtRegisteredClaims = map[string]bool{
	"iss":    true,
	"sub":    true,
	"iat":    true,
	"nbf":    true,
	"exp":    true,
	"cnf":    true,
	"vct":    true,
	"status": true,
}

// jwtRegisteredClaim reports whether name is a standard JWT/SD-JWT claim.
func jwtRegisteredClaim(name string) bool {
	return jwtRegisteredClaims[name]
}

// presetClaims returns the claims a preset requests of a credential: the
// claims the preset lists, or the VCTM's leaf claims, without the excluded
// ones.
func presetClaims(scopeCfg *model.VerificationPresetScope, meta *model.CredentialMetadata) []UIPresetClaim {
	var paths []claimpath.Pointer
	excluded := map[string]bool{}
	if scopeCfg != nil {
		for _, claim := range scopeCfg.Claims {
			paths = append(paths, claim.Path)
		}
		for _, claim := range scopeCfg.ExcludeClaims {
			excluded[claim.Path.String()] = true
		}
	}
	if len(paths) == 0 {
		paths = vctmLeafClaims(meta)
	}
	var out []UIPresetClaim
	for _, path := range paths {
		if !excluded[path.String()] {
			out = append(out, UIPresetClaim{Path: path})
		}
	}
	return out
}

// vctmLeafClaims returns the requestable VCTM claim paths no other claim
// path extends. An array-element path (e.g. ["nationalities", null])
// supersedes its parent (["nationalities"]). The key "null" of a leaf is
// null, as the earlier release requested it.
func vctmLeafClaims(meta *model.CredentialMetadata) []claimpath.Pointer {
	if meta == nil {
		return nil
	}
	vctm := meta.GetVCTM()
	if vctm == nil {
		return nil
	}
	all := requestableClaims(vctm)
	parents := map[string]bool{}
	for _, p := range all {
		for _, ancestor := range p.Ancestors() {
			parents[ancestor.String()] = true
		}
	}
	var leaves []claimpath.Pointer
	for _, p := range all {
		if !parents[p.String()] {
			leaves = append(leaves, nullKeysAsNull(p))
		}
	}
	return leaves
}

// nullKeysAsNull returns p with each key "null" read as null.
func nullKeysAsNull(p claimpath.Pointer) claimpath.Pointer {
	return p.Map(func(c claimpath.Component) claimpath.Component {
		if key, ok := c.KeyName(); ok && key == "null" {
			return claimpath.All()
		}
		return c
	})
}

// requestableClaims returns the VCTM claim paths, without the JWT
// registered claims and the claims without a path component.
func requestableClaims(vctm *sdjwtvc.VCTM) []claimpath.Pointer {
	var paths []claimpath.Pointer
	for _, vc := range vctm.Claims {
		if vc.Path.Len() == 0 {
			continue
		}
		if name, ok := vc.Path.FirstKey(); ok && jwtRegisteredClaim(name) {
			continue
		}
		paths = append(paths, vc.Path)
	}
	return paths
}

// augmentDCQLFromVCTM enriches the DCQL query using VCTM metadata.
// It:
//   - Replaces parent object paths with their nested sub-paths when the VCTM
//     defines children (e.g. ["address"] → ["address", "street_address"]),
//     unless a child is sd "never" and so only disclosed with its parent; the
//     parent is then kept and only its other children are added.
//   - Removes redundant parent paths when an array-element path is also present
//     (e.g. removes ["nationalities"] when ["nationalities", null] exists),
//     because sending both causes wallets to disclose only the parent array
//     without including element-level disclosures.
func (c *Client) augmentDCQLFromVCTM(dcql *openid4vp.DCQL) {
	if dcql == nil {
		return
	}
	for i, cred := range dcql.Credentials {
		meta := c.cfg.Common.CredentialMetadata[cred.ID]
		if meta == nil || meta.VCTM == nil {
			continue
		}
		dcql.Credentials[i].Claims = expandParentClaims(cred.Claims, vctmChildPaths(meta.VCTM))
	}
}

// vctmChildren is the VCTM claim paths beneath one top-level claim: the
// paths of two or more components that end in a key or an index.
type vctmChildren struct {
	all []claimpath.Pointer
	// independent are the children disclosed apart from the parent: those
	// whose sd is not "never".
	independent []claimpath.Pointer
	// atomic is set when a child is sd "never", so it is disclosed only
	// with its parent.
	atomic bool
}

// vctmChildPaths returns the children of each top-level VCTM claim, by the
// rendering of its pointer.
func vctmChildPaths(vctm *sdjwtvc.VCTM) map[string]vctmChildren {
	children := map[string]vctmChildren{}
	for _, vc := range vctm.Claims {
		last, ok := vc.Path.Last()
		if !ok || vc.Path.Len() < 2 || last.IsAll() {
			continue
		}
		key, ok := vc.Path.FirstKey()
		if !ok {
			continue
		}
		parent := claimpath.Keys(key).String()
		family := children[parent]
		family.all = append(family.all, vc.Path)
		if vc.SD == "never" {
			family.atomic = true
		} else {
			family.independent = append(family.independent, vc.Path)
		}
		children[parent] = family
	}
	return children
}

// expandParentClaims adds, for each single-key claim, the VCTM paths
// beneath it. It drops the parent when its children replace it, and one
// whose array-element path ["x", null] is also requested: the null path
// already asks for element-level disclosure, and keeping the parent makes
// wallets skip the element disclosures.
func expandParentClaims(claims []openid4vp.ClaimQuery, children map[string]vctmChildren) []openid4vp.ClaimQuery {
	existing := make(map[string]bool, len(claims))
	for _, claim := range claims {
		existing[claim.Path.String()] = true
	}
	removed := map[string]bool{}
	var added []openid4vp.ClaimQuery
	for _, claim := range claims {
		more, replaced := parentReplacement(claim.Path, children, existing)
		if replaced {
			removed[claim.Path.String()] = true
		}
		added = append(added, more...)
	}
	if len(removed) == 0 && len(added) == 0 {
		return claims
	}
	out := make([]openid4vp.ClaimQuery, 0, len(claims)+len(added))
	for _, claim := range append(claims, added...) {
		if !removed[claim.Path.String()] {
			out = append(out, claim)
		}
	}
	return out
}

// parentReplacement returns the VCTM paths beneath a single-key claim path
// that the query does not have yet, and reports whether they supersede the
// parent. A parent with an sd "never" child stays, and only its children
// disclosed apart from it are added. existing records the paths it
// returns.
func parentReplacement(path claimpath.Pointer, children map[string]vctmChildren, existing map[string]bool) ([]openid4vp.ClaimQuery, bool) {
	key, ok := singleKey(path)
	if !ok {
		return nil, false
	}
	if existing[claimpath.New(claimpath.Key(key), claimpath.All()).String()] {
		return nil, true
	}
	family, ok := children[path.String()]
	if !ok {
		return nil, false
	}
	wanted := family.all
	if family.atomic {
		wanted = family.independent
	}
	var added []openid4vp.ClaimQuery
	for _, child := range wanted {
		if !existing[child.String()] {
			added = append(added, openid4vp.ClaimQuery{Path: child})
			existing[child.String()] = true
		}
	}
	return added, !family.atomic
}

// singleKey returns the key of a pointer that is one key.
func singleKey(path claimpath.Pointer) (string, bool) {
	keys, ok := path.KeyNames()
	if !ok || len(keys) != 1 {
		return "", false
	}
	return keys[0], true
}
