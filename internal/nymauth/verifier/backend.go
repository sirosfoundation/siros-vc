package verifier

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// PresentationBackend checks one full proof using the verifier's own session.
// Longfellow v1 and Vega use the per-pseudonym Backend below. Other systems
// may verify all predicates in one call, including proofs with no pseudonym.
type PresentationBackend func(context.Context, PresentationRequest, openid4vp.EncodedZkpPresentation) (VerifiedPresentation, error)

type PresentationRequest struct {
	Query         openid4vp.CredentialQuery
	Offer         openid4vp.ZkpReqRequest
	ClientID      string
	Transcript    []byte
	VerifierInput [32]byte
	Now           time.Time
}

// VerifiedPresentation contains only claims the caller may publish.
type VerifiedPresentation struct {
	SystemID, ProofTime string
	Satisfied           []string
	Pseudonyms          map[string][]byte
	ReqSet              *int
}

type IssuerTrust func(ctx context.Context, der []byte, docType string, now time.Time) error

var ErrProofRejected = errors.New("nymauth: proof did not verify")

// Backend is one proof system's per-pseudonym verifier.
//
// Both systems answer the same question - does this proof hold for the
// statement this Verifier named, and what pseudonym does it reveal -
// so the dispatch holds one of these and does not care which system is
// behind it. What differs is everything below the interface: how the
// circuit is loaded, and what the native ABI takes.
//
// The returned pseudonym is the ONLY one a caller may act on. The
// value in the holder's response is a claim until a proof has been
// checked against it, and that happens here.
type Backend interface {
	// Verify checks proof against req and the pseudonym the holder
	// claimed, and returns the pseudonym this verifier may use.
	Verify(req Request, claimed [32]byte, proof []byte) ([32]byte, error)

	// Close releases the loaded circuit.
	Close() error
}

// Compile-time proof that both systems satisfy it, in every build. The
// stub pair carries the same methods, so a build without the native
// libraries fails here too if one of them drifts.
var (
	_ Backend = (*NativeVerifier)(nil)
	_ Backend = (*VegaVerifier)(nil)
)

// ErrPseudonymMismatch is a proof that verifies for a different
// pseudonym than the holder claimed.
//
// Separate from a proof that does not verify at all, because it is a
// different fact: the proof is sound, and the response's results do
// not match what it proves.
var ErrPseudonymMismatch = fmt.Errorf("nymauth: the proof is valid but reveals a different pseudonym than the response claimed")

// ErrBackendFault is a verification that did not happen.
//
// The native library panicked, the circuit artifact would not parse, the
// circuit is not one the library implements, or an argument this process
// assembled was null or past its cap. None of those say anything about
// the proof: nothing checked it.
//
// It exists because the caller renders a failed Verify as
// zkp_req_proof_did_not_verify - a 400, at WARN, telling a wallet author
// their proof was rejected. For a panicked library that is the wrong
// answer twice over: it sends the wallet author hunting a defect that is
// not theirs, and it files this verifier's own outage at the level
// reserved for someone else's mistake. A fault wears this sentinel, the
// caller leaves it unclassified, and it surfaces as a 5xx at ERROR like
// every other fault of ours.
//
// Both backends classify by the ABI status rather than by message text,
// and both default to a fault: an error whose status cannot be read is
// one this code does not understand, and the proof is not the thing to
// blame for that.
var ErrBackendFault = errors.New("nymauth: the proof system could not perform this verification")

// backendFault marks err as a fault of this verifier's own.
//
// Two %w verbs, so both the sentinel and the library's own error stay
// reachable: a caller asks errors.Is for the first and prints the second.
func backendFault(err error) error {
	return fmt.Errorf("%w: %w", ErrBackendFault, err)
}

// checkClaimed compares a revealed pseudonym with the claimed one in
// constant time.
//
// Needed by a backend whose ABI REVEALS the pseudonym rather than
// taking the claimed value and comparing internally - Vega does the
// former, Longfellow the latter. Constant time because the comparison
// is between a secret-derived identifier and a value an attacker
// supplies, and a byte-at-a-time answer would let one be searched for.
func checkClaimed(revealed, claimed [32]byte) error {
	if subtle.ConstantTimeCompare(revealed[:], claimed[:]) != 1 {
		return ErrPseudonymMismatch
	}
	return nil
}
