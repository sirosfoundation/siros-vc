//go:build zknative

package verifier

import (
	"errors"
	"fmt"

	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier/zknative"
)

// NativeAvailable reports whether the configurable Longfellow and Vega backends are linked.
const NativeAvailable = true

// NativeVerifier checks nym_auth proofs through zk-cred-longfellow's C
// ABI. Real in a build with the "zknative" tag; see native_stub.go for
// what every other build gets, and internal/nymauth/verifier/zknative for
// the binding itself.
type NativeVerifier struct {
	v *zknative.Verifier
}

// NewNativeVerifier loads a decompressed nym_auth circuit artifact.
//
// Loading is the expensive step, so keep the result and reuse it across
// verifications rather than loading per proof. Safe for concurrent use.
func NewNativeVerifier(circuit []byte, params CircuitParams) (*NativeVerifier, error) {
	v, err := zknative.NewVerifier(circuit, zknative.Params{
		BlockEncHash:  params.BlockEncHash,
		BlockEncSig:   params.BlockEncSig,
		HashCircuitID: params.HashCircuitID,
		SigCircuitID:  params.SigCircuitID,
	})
	if err != nil {
		return nil, err
	}
	return &NativeVerifier{v: v}, nil
}

// Close releases the circuit handle.
func (n *NativeVerifier) Close() error {
	if n == nil {
		return nil
	}
	return n.v.Close()
}

// Verify checks proof against req and the pseudonym the holder claimed,
// and returns the pseudonym the caller may use.
//
// Callers must use the RETURNED pseudonym and never the one they passed
// in, even though the two are equal whenever this returns nil. The
// claimed value arrived in the holder's response; it becomes an
// identifier this verifier may act on only once a proof has been
// checked against it, and the return value is the only place that has
// happened.
func (n *NativeVerifier) Verify(req Request, claimed [32]byte, proof []byte) ([32]byte, error) {
	if n == nil || n.v == nil {
		return [32]byte{}, backendFault(fmt.Errorf("nymauth: the native verifier is closed or nil"))
	}
	native, err := req.Native()
	if err != nil {
		return [32]byte{}, backendFault(err)
	}
	pseudonym, err := n.v.Verify(zknative.Request{
		IssuerKeyX:      native.IssuerKeyX[:],
		IssuerKeyY:      native.IssuerKeyY[:],
		Time:            native.Time,
		Earliest:        native.Earliest,
		Cutoff:          native.Cutoff,
		ChallengeDigest: native.ChallengeDigest[:],
		VerifierInput:   native.VerifierInput[:],
		TranscriptSeed:  native.TranscriptSeed,
	}, claimed[:], proof)
	if err != nil {
		return [32]byte{}, longfellowFault(err)
	}
	return pseudonym, nil
}

// longfellowFault marks the statuses that are this verifier's own.
//
// A circuit that will not load, a circuit this build of the library does
// not implement, a prover status on a verify call, and a panic caught at
// the FFI boundary are all artifacts or arguments THIS process supplied.
// The four left over are the proof's: a statement that does not hold, a
// refused proof, a credential the library could not read, and an input it
// could not parse - the proof's own framing, since everything else in the
// statement has been through Request.Check by the time this runs.
//
// An error carrying no status at all is a fault: it did not come from the
// library, so nothing looked at the proof.
func longfellowFault(err error) error {
	if errors.Is(err, zknative.ErrProofUnusable) {
		// The binding's own guard on the proof bytes, which are the
		// holder's. It carries no ABI status, so the default below
		// would read it as a fault of ours.
		return err
	}
	status, fromLibrary := zknative.StatusOf(err)
	if !fromLibrary {
		return backendFault(err)
	}
	switch status {
	case zknative.StatusInvalidInput, zknative.StatusMalformedCredential,
		zknative.StatusNotSatisfied, zknative.StatusProofRefused:
		return err
	default:
		return backendFault(err)
	}
}
