package configuration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirosfoundation/siros-vc/internal/nymauth"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	nymv2 "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

func v2Example(t *testing.T) *model.Cfg {
	t.Helper()
	block := guideYAMLBlock(t, filepath.Join("..", "..", "docs", "verifier", "NYM_AUTH_V2.md"), 1)
	var cfg model.Cfg
	require.NoError(t, yaml.Unmarshal([]byte(block), &cfg))
	require.NotNil(t, cfg.Verifier)
	require.NotNil(t, cfg.Verifier.NymAuth.V2)
	return &cfg
}

func TestV2Guide(t *testing.T) {
	cfg := v2Example(t)
	require.NoError(t, checkZkpReqPresetsAskForSomething(cfg))
	require.NoError(t, checkPresetValidationProfiles(cfg))
	require.Equal(t, openid4vp.ResponseModeDirectPostJWT, cfg.Verifier.OIDCRelyingPartyResponseMode())
	offer := cfg.Verifier.PreferredVPFormats.ZkpReq
	require.ElementsMatch(t, []string{nymv2.Compact, nymv2.Item, nymv2.CompactAge, nymv2.ItemAge}, offer.SystemIDValues)
	require.ElementsMatch(t, []string{nymv2.CompactBackend, nymv2.ItemBackend}, offer.Backends())
	for label, preset := range cfg.Verifier.Presets {
		items, err := json.Marshal(preset.Credentials["nym_auth"].Req)
		require.NoError(t, err)
		switch label {
		case "Verify age 16+":
			require.JSONEq(t, `[{"fn_id":"age_check","params":{"range":"16+"}}]`, string(items))
		case "Verify pseudonym":
			require.JSONEq(t, `[{"fn_id":"pseudonym","return":"nym","params":{"config":"known-offender-matching-ssc","ver":1,"prf":"aes-128"}}]`, string(items))
		default:
			t.Fatalf("unexpected preset %q", label)
		}
	}
	require.Len(t, cfg.Verifier.Presets, 2)
	if !nymv2.Available() {
		require.ErrorContains(t, checkNymAuthVerifier(cfg), "nymv2 build tag")
		return
	}
	sidecars := filepath.Join(os.Getenv("ZKP_GO_BUNDLE"), "artifacts", "longfellow-v2")
	cfg.Verifier.NymAuth.V2.CircuitDir = sidecars
	require.NoError(t, checkNymAuthVerifier(cfg))
	cfg.Verifier.NymAuth.V2 = nil
	require.Error(t, checkNymAuthVerifier(cfg), "advertised a disabled v2 backend")
	cfg.Verifier.NymAuth.V2 = &model.NymAuthV2{CircuitDir: t.TempDir()}
	require.ErrorIs(t, checkNymAuthVerifier(cfg), nymv2.ErrCircuit)
	cfg.Verifier.NymAuth.V2.CircuitDir = sidecars

	// Never advertise a mixed offer from the wallet-core-only binary.
	cfg.Verifier.NymAuth.Circuits = nymAuthCfg(t).Verifier.NymAuth.Circuits
	cfg.Verifier.NymAuth.VerifierID = "x509_san_dns:rp.example.com"
	offer.SystemIDValues = append(offer.SystemIDValues, nymauth.SystemLongfellowNymAuth)
	offer.ProofBackendValues = append(offer.ProofBackendValues, nymauth.ProofSystemLongfellow)
	if verifier.NativeAvailable {
		require.NoError(t, checkNymAuthVerifier(cfg))
	} else {
		require.ErrorContains(t, checkNymAuthVerifier(cfg), "zknative build tag")
	}
}

func TestV2ConfigurationRefusals(t *testing.T) {
	for name, modify := range map[string]func(*model.Verifier){
		"missing PDP":                  func(v *model.Verifier) { v.Trust.PDPURL = "" },
		"invalid configurable circuit": func(v *model.Verifier) { v.NymAuth.Circuits.Allow = []model.NymAuthCircuit{{}} },
		"wrong verifier":               func(v *model.Verifier) { v.NymAuth.VerifierID = "x509_san_dns:other.example" },
		"wrong client id scheme":       func(v *model.Verifier) { v.ClientIDScheme = "did" },
		"no systems":                   func(v *model.Verifier) { v.PreferredVPFormats.ZkpReq.SystemIDValues = nil },
		"unknown system":               func(v *model.Verifier) { v.PreferredVPFormats.ZkpReq.SystemIDValues[0] = "unknown" },
		"backend without a system":     func(v *model.Verifier) { v.PreferredVPFormats.ZkpReq.ProofBackendValues[0] = "vega-v1" },
		"ambiguous filters":            func(v *model.Verifier) { v.PreferredVPFormats.ZkpReq.ProofSystemValues = []string{} },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := v2Example(t)
			modify(cfg.Verifier)
			err := checkNymAuthVerifier(cfg)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "build tag")
			require.NotErrorIs(t, err, nymv2.ErrCircuit)
		})
	}
}
