//go:build nymv2 && cgo

package apiv1

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/internal/nymauth"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/circuits"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	nymv2 "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"
	"github.com/stretchr/testify/require"
)

// The wallet tokens include real proofs. Only the external PDP is simulated.
func TestV2WalletProofsAtVerifier(t *testing.T) {
	root := filepath.Join("..", "..", "nymauth", "verifier", "testdata", "v2")
	for _, profile := range []string{"compact", "item", "compact-age", "item-age", "pid-age"} {
		for _, suffix := range []string{"", "-dc"} {
			t.Run(profile+suffix, func(t *testing.T) {
				raw, err := os.ReadFile(filepath.Join(root, profile+suffix+".json"))
				require.NoError(t, err)
				var f struct {
					Query                                                   openid4vp.CredentialQuery
					Metadata                                                openid4vp.ClientMetadata
					Token                                                   json.RawMessage
					ClientID, Nonce, Origin, ResponseURI, System, Pseudonym string
					Thumbprint                                              []byte
					Now                                                     int64
				}
				require.NoError(t, json.Unmarshal(raw, &f))
				require.Empty(t, f.Query.Raw)
				pdp := &fakeTrustEvaluator{trusted: true}
				c := refusalClient(t, pdp)
				cfg := c.cfg.Verifier
				cfg.PreferredVPFormats = f.Metadata.VPFormatsSupported
				cfg.NymAuth = model.NymAuthVerifier{
					Enable: true, V2: &model.NymAuthV2{CircuitDir: filepath.Join(os.Getenv("ZKP_GO_BUNDLE"), "artifacts", "longfellow-v2")},
				}
				if os.Getenv("NYMV2_BUNDLE") == "1" {
					cfg.NymAuth.V2.CircuitDir = ""
				}
				c.nymAuthCircuits, err = circuits.NewVerifierAllowlist(t.Context(), cfg)
				require.NoError(t, err)
				c.registerCircuitBackends()
				session := &cache.AuthorizationContext{
					ClientID: f.ClientID, Nonce: f.Nonce,
					OfferedZkpReqSystemIDs:    c.offeredZkpReqSystemIDs(),
					OfferedZkpReqProofSystems: c.offeredZkpReqProofSystems(),
				}
				build := circuitZkTranscripts[circuitZkChannelFor(f.Origin != "")]
				transcript, err := build(f.Origin, session.ClientID, session.Nonce, f.ResponseURI, f.Thumbprint)
				require.NoError(t, err)
				now := time.Unix(f.Now, 0)
				request := c.circuitZkRequestFor(session, f.Query)
				wire, err := openid4vp.ReadZkpReqResponse(f.Token, request)
				require.NoError(t, err)
				in := verifier.PresentationRequest{Query: f.Query, Offer: request, ClientID: f.ClientID, Transcript: transcript, Now: now}
				verify := func(in verifier.PresentationRequest) error {
					in.Offer = c.circuitZkRequestFor(session, in.Query)
					_, _, err := c.verifyCircuitProofs(t.Context(), "test", in, wire)
					return err
				}
				credentials, format, err := c.verifyCircuitProofs(t.Context(), "test", in, wire)
				require.NoError(t, err)
				require.Equal(t, FormatZkpReq, format)
				require.Len(t, credentials, 1)
				got := credentials[0]
				require.NotNil(t, pdp.seen)
				require.Equal(t, f.Query.Meta.DoctypeValue, pdp.seen.DocType)
				require.Equal(t, f.System, got.Credential[nymauth.ClaimCircuitID])
				circuit, ok := nymv2.Lookup(f.System)
				require.True(t, ok)
				require.Equal(t, circuit.Backend, got.Credential[nymauth.ClaimProofSystem])
				require.Equal(t, now.UTC().Format(openid4vp.ProofTimeLayout), got.Credential[nymauth.ClaimProofTime])
				if circuit.AgeOnly {
					require.Equal(t, true, got.Credential["age_check"])
					require.NotContains(t, got.Credential, "nym")
				} else {
					nym, err := hex.DecodeString(f.Pseudonym)
					require.NoError(t, err)
					require.Equal(t, base64.RawURLEncoding.EncodeToString(nym), got.Credential["nym"])
					require.NotContains(t, got.Credential, "age_check")
				}
				if profile+suffix == "item-dc" {
					require.Equal(t, 0, got.Credential["req_set"])
				}
				refused := func(input verifier.PresentationRequest, code string) {
					t.Helper()
					err := verify(input)
					require.Error(t, err)
					e := helpers.NewErrorFromError(err)
					require.Equal(t, http.StatusBadRequest, e.HTTPStatus)
					require.Equal(t, code, e.Title)
				}
				pdp.trusted = false
				refused(in, CodeZkpReqIssuerNotTrusted)
				pdp.trusted = true
				changed := in
				changed.Now = now.Add(time.Hour)
				refused(changed, CodeZkpReqProofDidNotVerify)
				changed = in
				changed.Transcript = slices.Clone(transcript)
				changed.Transcript[len(transcript)-1] ^= 1
				refused(changed, CodeZkpReqProofDidNotVerify)
				// A changed proof must fail under the selected backend.
				wire[0].CBOR[len(wire[0].CBOR)-1] ^= 1
				refused(in, CodeZkpReqProofDidNotVerify)
				wire[0].CBOR[len(wire[0].CBOR)-1] ^= 1
				cfg.PreferredVPFormats.ZkpReq.SystemIDValues = nil
				require.Error(t, verify(in), "withdrawn circuit")
				cfg.PreferredVPFormats.ZkpReq.SystemIDValues = session.OfferedZkpReqSystemIDs
				session.OfferedZkpReqSystemIDs = nil
				require.Error(t, verify(in), "missing snapshot")
			})
		}
	}
}
