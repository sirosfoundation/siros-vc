//go:build zknative

package apiv1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/circuits"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// A published reference proof, driven through verifyCircuitZkPresentation
// rather than through a backend's Verify.
//
// The backends' own tests check that each library verifies its archive's
// proof. They say nothing about THIS path, which is where the request the
// proof is checked against is assembled: the session transcript, doc type
// and verifier_input come off circuitZkSession, T off session.Now, and the
// age bounds are mapped out of the req item's ge/gt/le/lt rather than
// stated as circuit inputs. Every one of those is a public input, so a
// wiring mistake in any of them is a proof that does not verify - and
// until now nothing here would have noticed, because no test ran a real
// proof through the assembly.
//
// Both proof systems, because the assembly is shared and the dispatch is
// not: a change that suited one library and broke the other would pass a
// single-system test.

// referenceFixture is one proof system's published nym_auth vectors, in
// the shape this path needs them.
type referenceFixture struct {
	systemID        string
	entry           circuits.Entry
	artifact, proof []byte
	issuerKey       *ecdsa.PublicKey
	docType         string
	now             time.Time
	cutoff          string
	clientID        string
	origin, nonce   string
	verifierInput   [32]byte
	pseudonym       []byte
	// otherPseudonym is a second verifier's pseudonym from the same
	// fixture, which is what makes the scoping case honest.
	otherPseudonym []byte
}

func loadReferenceFixture(t *testing.T, dir, artifactName, proofName string, entry circuits.Entry) referenceFixture {
	t.Helper()

	read := func(name string) []byte {
		path := filepath.Join(dir, name)
		raw, err := os.ReadFile(path)
		require.NoErrorf(t, err, "the nym_auth vectors are not staged (%s); run `make zk-native-lib zk-native-lib-vega`", path)
		return raw
	}

	var verifierJSON struct {
		IssuerKey string `json:"issuer_key"`
		Mdoc      struct {
			DocType  string `json:"doc_type"`
			Time     string `json:"time"`
			Earliest string `json:"earliest"`
			Cutoff   string `json:"cutoff"`
		} `json:"mdoc"`
	}
	require.NoError(t, json.Unmarshal(read("verifier.json"), &verifierJSON))

	// The fixture's lower bound is the circuits' "no lower bound"
	// sentinel. An age_check item with only an upper bound maps to
	// exactly that, so the item below reproduces the fixture's own
	// statement - if this ever stops being true the mapping has to be
	// stated differently, and saying so here is cheaper than a proof
	// that mysteriously will not verify.
	require.Equal(t, verifier.NoLowerBound, verifierJSON.Mdoc.Earliest,
		"this fixture is reproduced by an upper-bound-only age_check")

	var pseudonymJSON struct {
		Verifiers []struct {
			ClientID      string `json:"client_id"`
			Origin        string `json:"origin"`
			Nonce         string `json:"nonce"`
			VerifierInput string `json:"verifier_input"`
			Pseudonym     string `json:"pseudonym"`
		} `json:"verifiers"`
	}
	require.NoError(t, json.Unmarshal(read("pseudonym.json"), &pseudonymJSON))
	require.GreaterOrEqual(t, len(pseudonymJSON.Verifiers), 2)
	first, second := pseudonymJSON.Verifiers[0], pseudonymJSON.Verifiers[1]

	decoder, err := zstd.NewReader(nil)
	require.NoError(t, err)
	defer decoder.Close()
	artifact, err := decoder.DecodeAll(read(artifactName), nil)
	require.NoError(t, err)

	const sep = ","
	i := len(verifierJSON.IssuerKey) / 2
	require.Equal(t, sep, verifierJSON.IssuerKey[i:i+1])
	x, okX := new(big.Int).SetString(verifierJSON.IssuerKey[:i], 16)
	y, okY := new(big.Int).SetString(verifierJSON.IssuerKey[i+1:], 16)
	require.True(t, okX && okY)

	now, err := time.Parse(verifier.TimeLayout, verifierJSON.Mdoc.Time)
	require.NoError(t, err)

	rawInput, err := hex.DecodeString(first.VerifierInput)
	require.NoError(t, err)
	require.Len(t, rawInput, 32)
	var verifierInput [32]byte
	copy(verifierInput[:], rawInput)

	pseudonym, err := hex.DecodeString(first.Pseudonym)
	require.NoError(t, err)
	otherPseudonym, err := hex.DecodeString(second.Pseudonym)
	require.NoError(t, err)

	return referenceFixture{
		systemID:       entry.SystemID,
		entry:          entry,
		artifact:       artifact,
		proof:          read(proofName),
		issuerKey:      &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y},
		docType:        verifierJSON.Mdoc.DocType,
		now:            now,
		cutoff:         verifierJSON.Mdoc.Cutoff,
		clientID:       first.ClientID,
		origin:         first.Origin,
		nonce:          first.Nonce,
		verifierInput:  verifierInput,
		pseudonym:      pseudonym,
		otherPseudonym: otherPseudonym,
	}
}

// session is the circuitZkSession this path takes its public inputs from.
func (f referenceFixture) session(t *testing.T) circuitZkSession {
	t.Helper()
	transcript, err := verifier.MdocSessionTranscript(f.origin, f.nonce, nil)
	require.NoError(t, err)
	return circuitZkSession{
		Transcript:    transcript,
		DocType:       f.docType,
		VerifierInput: f.verifierInput,
		Now:           f.now,
		NowSource:     "fixture",
	}
}

// items are the req items this verifier would have sent: one pseudonym,
// one age_check whose ge/gt/le/lt the assembly maps to the circuits'
// bounds.
func (f referenceFixture) items() []openid4vp.ReqItem {
	return []openid4vp.ReqItem{
		{FnID: openid4vp.FunctionPseudonym, Return: "nym", Params: map[string]any{"config": "default"}},
		{FnID: verifier.FunctionAgeCheck, Return: "old_enough", Params: map[string]any{"le": f.cutoff}},
	}
}

func (f referenceFixture) presentation() openid4vp.ZkpPresentation {
	return openid4vp.ZkpPresentation{
		SystemID:   f.systemID,
		Proof:      f.proof,
		Pseudonyms: map[string][]byte{"nym": f.pseudonym},
		Satisfied:  []string{"old_enough"},
	}
}

// clientWithBackend is a Client whose loaded-verifier cache already holds
// the fixture's backend, so the test exercises the dispatch and the
// request assembly without also standing up an allowlist and its
// artifact store - which newNymAuthBackend's own tests cover.
func clientWithBackend(t *testing.T, f referenceFixture) *Client {
	t.Helper()
	backend, err := newNymAuthBackend(f.entry, f.artifact)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })

	client, _ := CreateTestClientWithMock(t, nil)
	client.nymAuthVerifiers = map[nymAuthVerifierKey]loadedNymAuthCircuit{
		{systemID: f.systemID, config: "default", issuerAlg: f.entry.IssuerAlg}: {
			backend: backend,
			entry:   f.entry,
		},
	}
	return client
}

func referenceFixtures(t *testing.T) map[string]referenceFixture {
	t.Helper()
	return map[string]referenceFixture{
		"longfellow": loadReferenceFixture(t,
			"../../../third_party/zk-cred-longfellow/test-vectors/nymauth",
			"mdoc-circuits.zst", "mdoc-proof.bin", longfellowFixtureParams),
		"vega": loadReferenceFixture(t,
			"../../../third_party/zk-cred-vega/test-vectors/nymauth",
			"shapes.zst", "reference-proof.bin",
			circuits.Entry{
				SystemID:  nymauth.SystemVegaNymAuth,
				Config:    "default",
				IssuerAlg: nymauth.AlgES256,
				DeviceAlg: nymauth.AlgES256,
			}),
	}
}

// The published proof verifies through this path, and the pseudonym the
// caller may act on is the one the library RETURNED.
func TestAReferenceProofVerifiesThroughTheDispatch(t *testing.T) {
	for name, f := range referenceFixtures(t) {
		t.Run(name, func(t *testing.T) {
			client := clientWithBackend(t, f)

			verified, err := client.verifyCircuitZkPresentation(
				t.Context(), f.presentation(), f.session(t), f.items(), f.issuerKey)
			require.NoError(t, err)
			require.Contains(t, verified, "nym")
			assert.Equal(t, f.pseudonym, verified["nym"],
				"the published pseudonym must be the one the proof established")

			// And it reaches the scope cache as the claim a consumer reads.
			credential, err := circuitZkCredential("scope", f.presentation(), verified)
			require.NoError(t, err)
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(f.pseudonym), credential.Credential["nym"])
			assert.Equal(t, true, credential.Credential["old_enough"])
		})
	}
}

// Every public input this path assembles has to be load-bearing. If any
// of these verified, the proof would have been checked against a
// statement other than the one the verifier asked for - which is the
// failure a wiring mistake here produces.
func TestAReferenceProofIsRefusedAgainstAnythingElse(t *testing.T) {
	for name, f := range referenceFixtures(t) {
		t.Run(name, func(t *testing.T) {
			client := clientWithBackend(t, f)
			ctx := t.Context()

			t.Run("a tampered proof", func(t *testing.T) {
				presentation := f.presentation()
				tampered := append([]byte{}, f.proof...)
				tampered[len(tampered)/2] ^= 0x01
				presentation.Proof = tampered

				_, err := client.verifyCircuitZkPresentation(ctx, presentation, f.session(t), f.items(), f.issuerKey)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "did not verify")
			})

			t.Run("another verifier's pseudonym", func(t *testing.T) {
				presentation := f.presentation()
				presentation.Pseudonyms = map[string][]byte{"nym": f.otherPseudonym}

				_, err := client.verifyCircuitZkPresentation(ctx, presentation, f.session(t), f.items(), f.issuerKey)
				assert.Error(t, err, "a pseudonym is pairwise; another verifier's must not verify here")
			})

			t.Run("a widened age window", func(t *testing.T) {
				items := f.items()
				items[1].Params = map[string]any{"le": "2030-01-01"}

				_, err := client.verifyCircuitZkPresentation(ctx, f.presentation(), f.session(t), items, f.issuerKey)
				assert.Error(t, err, "the proof is bound to the window it was made against")
			})

			t.Run("another verification time", func(t *testing.T) {
				session := f.session(t)
				session.Now = session.Now.AddDate(1, 0, 0)

				_, err := client.verifyCircuitZkPresentation(ctx, f.presentation(), session, f.items(), f.issuerKey)
				assert.Error(t, err, "T is a public input, bit for bit")
			})

			t.Run("another session transcript", func(t *testing.T) {
				session := f.session(t)
				transcript, err := verifier.MdocSessionTranscript(f.origin, "a-different-nonce", nil)
				require.NoError(t, err)
				session.Transcript = transcript

				_, err = client.verifyCircuitZkPresentation(ctx, f.presentation(), session, f.items(), f.issuerKey)
				assert.Error(t, err, "the proof is bound to the handover it was made for")
			})

			t.Run("another verifier_input", func(t *testing.T) {
				session := f.session(t)
				session.VerifierInput[0] ^= 0x01

				_, err := client.verifyCircuitZkPresentation(ctx, f.presentation(), session, f.items(), f.issuerKey)
				assert.Error(t, err, "the pseudonym is scoped to this verifier")
			})
		})
	}
}

// A request this verifier assembled but cannot be verified against is a
// fault of ours, and must not be reported to the wallet as a refused
// proof.
//
// Two age_check items in one query are two contributions from one
// function, which Request.Check refuses. Before, that error came back
// from Verify like any other and the loop classified it as
// zkp_req_proof_did_not_verify - a 400 sending the holder's author
// hunting for a defect in a proof that was never looked at.
func TestARequestThisVerifierCannotUseIsNotTheWalletsFault(t *testing.T) {
	for name, f := range referenceFixtures(t) {
		t.Run(name, func(t *testing.T) {
			client := clientWithBackend(t, f)

			items := append(f.items(), openid4vp.ReqItem{
				FnID: verifier.FunctionAgeCheck, Return: "also_old_enough",
				Params: map[string]any{"le": f.cutoff},
			})

			_, err := client.verifyCircuitZkPresentation(
				t.Context(), f.presentation(), f.session(t), items, f.issuerKey)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "contributes twice")
			assert.NotContains(t, err.Error(), "did not verify",
				"our own request is not a proof the wallet got wrong")

			var refusal *zkpReqRefusal
			assert.NotErrorAs(t, err, &refusal,
				"an unclassified error is what keeps this a 5xx")
		})
	}
}
