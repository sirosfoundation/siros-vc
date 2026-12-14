//go:build zknative

package apiv1

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"sync"

	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/circuits"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// verifyCircuitZkPresentation checks one validated presentation's
// proof, and returns the pseudonyms the caller may act on.
//
// The returned map is the ONLY source of a verified pseudonym. The
// values in the presentation are what the holder sent; they become
// identifiers this verifier may use only once a proof has been
// checked against them, and that happens here.
//
// issuerKey must come from the resolved and trusted issuer chain.
// Everything else comes from session and items, which are this
// verifier's own - Request.Check refuses a request built any other
// way.
func (c *Client) verifyCircuitZkPresentation(
	ctx context.Context,
	presentation openid4vp.ZkpPresentation,
	session circuitZkSession,
	items []openid4vp.ReqItem,
	issuerKey any,
) (map[string][]byte, error) {
	key, ok := issuerKey.(*ecdsa.PublicKey)
	if !ok || key == nil {
		return nil, fmt.Errorf("zkp_req: no issuer key resolved for this presentation")
	}

	request, err := circuitZkVerifierRequest(session, key, items)
	if err != nil {
		return nil, err
	}

	// The issuer's algorithm follows the key that was RESOLVED off
	// the credential's trusted chain, never anything the holder
	// stated, and it is what selects the circuit build: a P-384
	// issuer must be checked by the P-384 build or not at all.
	//
	// An error here is this deployment meeting a credential whose
	// curve no circuit implements. Unclassified, so it surfaces as a
	// 5xx per the doctrine at the top of circuit_zk_refusal.go - the
	// holder presented a credential from an issuer this verifier
	// trusts, and having no circuit for it is ours to fix.
	issuerAlg, err := nymauth.AlgorithmForCurve(key.Curve)
	if err != nil {
		return nil, fmt.Errorf("zkp_req: %w", err)
	}

	// checked counts the items whose proof was ACTUALLY verified.
	//
	// The loop below calls the native verifier once per pseudonym
	// item and not at all for anything else, so a request carrying
	// only predicates - an age_check with no pseudonym - would run it
	// zero times and return an empty map and a nil error. The caller
	// reads nil as "verified" and caches the presentation's
	// "satisfied": true as a checked fact. It is not: in that path
	// nothing looked at the proof at all, so any base64url bytes
	// would do, and the predicate would be asserted by the holder and
	// believed by the verifier.
	//
	// Counted rather than special-cased on item.FnID, because the
	// invariant is "something was checked", not "a pseudonym was
	// asked for" - a function added later that this loop skips would
	// otherwise reopen exactly this hole, silently.
	checked := 0
	verified := map[string][]byte{}
	for _, item := range items {
		if item.FnID != openid4vp.FunctionPseudonym {
			continue
		}
		claimed, present := presentation.Pseudonyms[item.Return]
		if !present {
			// Unreachable after validation, which requires exactly
			// the request's handles - and checked anyway, because
			// the alternative is verifying against a zero pseudonym.
			return nil, refuseZkpReq(CodeZkpReqNoPseudonym,
				fmt.Sprintf("no pseudonym for handle %q", item.Return), nil)
		}

		var claimedArray [32]byte
		if len(claimed) != len(claimedArray) {
			// NOT a refusal, and not a truncation either.
			//
			// The shared validator sizes a pseudonym by the item's prf,
			// and hashdh-bls12381g1 is 48 bytes - which this build's
			// backend interface has nowhere to put: Verify takes and
			// returns [32]byte. copy() would have silently compared the
			// first 32 and ignored the rest, so a proof over a 32-byte
			// value could be accepted for a request that asked for a
			// different pseudonym function, and the published pseudonym
			// would be the truncation.
			//
			// 5xx and unclassified, per the doctrine at the top of
			// circuit_zk_refusal.go: the request is this verifier's own,
			// so a prf it cannot verify is a misconfiguration here and
			// not a bad presentation. Telling the wallet its
			// presentation was refused would send its author hunting for
			// a defect that is not there.
			prf, _ := item.Params["prf"].(string)
			return nil, fmt.Errorf(
				"zkp_req: the %q request item asks for prf %q, whose pseudonym is %d bytes, and this build verifies %d-byte pseudonyms only",
				item.Return, prf, len(claimed), len(claimedArray))
		}

		config, err := circuitZkConfigOf(item)
		if err != nil {
			return nil, err
		}

		// Checked HERE, before Verify and after the build is
		// resolved, because of where the answer goes.
		//
		// Verify runs the same Check as its first act and returns its
		// error like any other - and the branch below turns anything
		// Verify returns into zkp_req_proof_did_not_verify, a 400 that
		// tells the wallet its proof was rejected. But this request is
		// assembled from THIS verifier's own session and req items: two
		// age_check items in one query are two contributions from one
		// function, which Check refuses, and nothing about that is the
		// wallet's doing. Its author would be sent hunting for a defect
		// in a proof that was never looked at.
		//
		// Unclassified, so it surfaces as 5xx per the doctrine at the
		// top of circuit_zk_refusal.go: a request this verifier cannot
		// verify against is a fault of ours. The refusals above it -
		// a missing pseudonym, a pseudonym this build cannot hold -
		// still run first and still name what is actually wrong
		// rather than the first thing a half-built request trips
		// over.
		//
		// It can no longer run before the build is resolved, because
		// what it checks the issuer key against is the build's own
		// algorithm. Loading first costs nothing in how an error is
		// reported: a circuit that will not load is unclassified too,
		// so neither is ever dressed up as a refused proof.
		loaded, err := c.circuitZkVerifier(ctx, presentation.SystemID, config, issuerAlg.ID)
		if err != nil {
			return nil, err
		}

		// A per-item copy. The configuration is the item's, so the
		// build - and with it the algorithms - can differ between two
		// items of one presentation, and mutating the shared request
		// would carry one item's build into the next one's check.
		//
		// The algorithms come from the ENTRY the handle was loaded
		// from: they are what the issuer key is compared against and
		// what the challenge's COSE header is derived from, and
		// taking them from anywhere else would check a proof under
		// arithmetic the artifact was not built for.
		itemRequest := request
		itemRequest.IssuerAlg = loaded.entry.IssuerAlg
		itemRequest.DeviceAlg = loaded.entry.DeviceAlg

		if err := itemRequest.Check(); err != nil {
			return nil, fmt.Errorf("zkp_req: this verifier's own request cannot be verified against: %w", err)
		}

		copy(claimedArray[:], claimed)
		pseudonym, err := loaded.backend.Verify(itemRequest, claimedArray, presentation.Proof)
		if errors.Is(err, verifier.ErrBackendFault) {
			// Not a refusal: the backend never got as far as the
			// proof. A panic caught at the FFI boundary, a circuit
			// artifact that will not parse, a statement this process
			// assembled wrongly - all of them ours.
			//
			// Left unclassified so it surfaces as a 5xx at ERROR, per
			// the doctrine at the top of circuit_zk_refusal.go. The
			// branch below would otherwise answer a panicked library
			// with zkp_req_proof_did_not_verify: a 400 at WARN,
			// sending a wallet author to look for a defect in a proof
			// nothing read, while this verifier's own outage is filed
			// at the level kept for someone else's mistake.
			return nil, fmt.Errorf("zkp_req: the proof system could not check the %q proof: %w", item.Return, err)
		}
		if err != nil {
			// The proof did not verify against the issuer key the key
			// set established. Which handle it was is the useful part
			// for a prover; WHY is deliberately not elaborated, since
			// the only honest answer is "the proof is not valid for
			// these public inputs".
			return nil, refuseZkpReq(CodeZkpReqProofDidNotVerify,
				fmt.Sprintf("the proof did not verify for handle %q", item.Return), err)
		}
		// The RETURNED value, never the claimed one.
		verified[item.Return] = pseudonym[:]
		checked++
	}

	if checked == 0 {
		// Fail closed. The proof is one proof over the whole request,
		// and the only way this build has to check it is a pseudonym
		// item's Verify - so with none, there is no verification to
		// do and no way to say the predicates hold.
		//
		// A predicate-only request is therefore one this verifier
		// must not send; refused here rather than only where requests
		// are built, because this is the point that cannot be
		// bypassed.
		return nil, refuseZkpReq(CodeZkpReqNothingChecked,
			fmt.Sprintf("this request asks only for predicates, and the proof is checked by verifying a pseudonym; "+
				"a predicate-only request has no verification path in this build, so its %d result(s) cannot be accepted", len(items)), nil)
	}
	return verified, nil
}

// circuitZkConfigOf reads the pseudonym configuration a req item asked
// for.
//
// From the REQUEST, which this verifier sent. The configuration
// selects the circuit build, and the build decides the pseudonym's
// domain separator - so taking it from the response would let the
// holder choose which pseudonym function it is measured by.
func circuitZkConfigOf(item openid4vp.ReqItem) (string, error) {
	value, present := item.Params["config"]
	if !present {
		return "", fmt.Errorf("zkp_req: the %q request item names no pseudonym configuration", item.Return)
	}
	config, ok := value.(string)
	if !ok || config == "" {
		return "", fmt.Errorf("zkp_req: the %q request item's configuration is not a string", item.Return)
	}
	return config, nil
}

// circuitZkVerifier returns a loaded verifier for a proof system and
// configuration, loading it once.
//
// Loading is the expensive step - about 0.15 s and a megabyte of
// artifact for Longfellow, and for Vega roughly 12.5 MB of verifier key
// derived from the shapes - and neither handle holds any interior
// mutability, so one per build is reused across presentations and
// goroutines.
//
// systemID is the system the PRESENTATION states, already checked
// against the ones this request offered. It selects the build beside
// the configuration, and the two together are what the allowlist is
// keyed by - a verifier may allow both Longfellow and Vega for one
// configuration, and they are different artifacts.
func (c *Client) circuitZkVerifier(ctx context.Context, systemID, config, issuerAlg string) (loadedNymAuthCircuit, error) {
	c.nymAuthMu.Lock()
	defer c.nymAuthMu.Unlock()

	key := nymAuthVerifierKey{systemID: systemID, config: config, issuerAlg: issuerAlg}
	if loaded, ok := c.nymAuthVerifiers[key]; ok {
		// A hit needs no allowlist: the entry travelled in with the
		// handle, and it is the one this artifact was loaded from.
		return loaded, nil
	}
	if c.nymAuthCircuits == nil {
		return loadedNymAuthCircuit{}, fmt.Errorf("zkp_req: verifier.nym_auth is not enabled")
	}

	entry, err := c.nymAuthCircuits.Entry(systemID, config, issuerAlg)
	if err != nil {
		return loadedNymAuthCircuit{}, err
	}
	artifact, err := c.nymAuthCircuits.Artifact(ctx, systemID, config, issuerAlg)
	if err != nil {
		return loadedNymAuthCircuit{}, err
	}

	backend, err := newNymAuthBackend(entry, artifact)
	if err != nil {
		return loadedNymAuthCircuit{}, fmt.Errorf("zkp_req: loading the %s circuit: %w", entry, err)
	}

	loaded := loadedNymAuthCircuit{backend: backend, entry: entry}
	if c.nymAuthVerifiers == nil {
		c.nymAuthVerifiers = map[nymAuthVerifierKey]loadedNymAuthCircuit{}
	}
	c.nymAuthVerifiers[key] = loaded
	c.log.Info("Loaded a nym_auth circuit", "system_id", systemID, "config", config,
		"issuer_alg", entry.IssuerAlg, "device_alg", entry.DeviceAlg,
		"artifact_bytes", entry.Bytes, "artifact_sha256", entry.SHA256)
	return loaded, nil
}

// newNymAuthBackend builds the verifier that belongs to an allowed
// entry's proof system.
//
// The system decides what loading means, and the two are not alike.
// Longfellow loads a circuit artifact together with the four Ligero
// parameters the entry carries. Vega loads R1CS SHAPES and takes no
// parameters at all: it derives the verifier key from them, so the
// artifact digest the allowlist already pins is the circuit's whole
// identity, and there is nothing else for an entry to name. That is
// why pkg/nymauth/circuits REFUSES a Vega entry that carries Ligero
// parameters - they would be configuration nothing ever reads.
//
// Taken from the ENTRY rather than from the presented system_id. The
// two are equal here by construction, since the entry was looked up by
// that key, but the entry is the operator's statement about which
// library may open this artifact, and that is the right thing to
// dispatch on.
func newNymAuthBackend(entry circuits.Entry, artifact []byte) (verifier.Backend, error) {
	switch entry.SystemID {
	case nymauth.SystemLongfellowNymAuth:
		return verifier.NewNativeVerifier(artifact, verifier.CircuitParams{
			BlockEncHash:  entry.BlockEncHash,
			BlockEncSig:   entry.BlockEncSig,
			HashCircuitID: entry.HashCircuitID,
			SigCircuitID:  entry.SigCircuitID,
		})
	case nymauth.SystemVegaNymAuth:
		return verifier.NewVegaVerifier(artifact)
	default:
		// Unreachable: nymauth.CheckSystemID runs when the allowlist is
		// built, so an entry with any other system never reaches a
		// loaded Allowlist. Refused rather than left to fall through,
		// because the alternative to a backend is no verification.
		return nil, fmt.Errorf("no nym_auth verifier for proof system %q; this build knows %v",
			entry.SystemID, nymauth.Systems())
	}
}

// Compile-time assertion that the allowlist type is the one the
// client holds, so the stub build and this one cannot drift.
var _ = (*circuits.Allowlist)(nil)

var _ sync.Locker = (*sync.Mutex)(nil)
