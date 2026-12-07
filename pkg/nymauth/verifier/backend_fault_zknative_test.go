//go:build zknative

package verifier

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/SUNET/vc/pkg/nymauth/verifier/zknative"
	"github.com/SUNET/vc/pkg/nymauth/verifier/zknative_vega"
)

// Both ABIs share one status enum between the prover and the verifier,
// and both put "the proof is wrong" and "I crashed" in it. A caller that
// reads a failed Verify as a refused proof therefore tells a wallet
// author their proof was rejected by a library that never read it.
//
// These pin the line per status code rather than per message, because
// the message is what the line used to be drawn from and the codes are
// what the libraries actually promise.

func TestVegaStatusesAreSplitIntoFaultsAndRefusals(t *testing.T) {
	faults := map[string]zknative_vega.Status{
		"the library panicked":                zknative_vega.StatusInternal,
		"shapes that would not parse":         zknative_vega.StatusInvalidShapes,
		"shapes that are not a known circuit": zknative_vega.StatusUnknownCircuit,
		"an argument we assembled":            zknative_vega.StatusInvalidArg,
		"a prover status on a verify call":    zknative_vega.StatusProverFailed,
	}
	for name, status := range faults {
		t.Run("fault: "+name, func(t *testing.T) {
			err := vegaFault(&zknative_vega.Error{Status: status, During: "verifying the proof"})
			assert.ErrorIs(t, err, ErrBackendFault)
			assert.Contains(t, err.Error(), "verifying the proof", "the library's own words must survive for the log")
		})
	}

	refusals := map[string]zknative_vega.Status{
		"a proof that is not valid":         zknative_vega.StatusProofInvalid,
		"a proof for other values":          zknative_vega.StatusMismatch,
		"a malformed input":                 zknative_vega.StatusInvalidInput,
		"a credential the prover refused":   zknative_vega.StatusRefusedCredential,
		"an issuer signature it refused":    zknative_vega.StatusRefusedIssuerSignature,
		"a device signature it refused":     zknative_vega.StatusRefusedDeviceSignature,
		"a seed that does not open the ssc": zknative_vega.StatusRefusedSeedMismatch,
	}
	for name, status := range refusals {
		t.Run("refusal: "+name, func(t *testing.T) {
			err := vegaFault(&zknative_vega.Error{Status: status, During: "verifying the proof"})
			assert.NotErrorIs(t, err, ErrBackendFault)
		})
	}

	// An error that did not come from the library is a fault: nothing
	// in it says a proof was read.
	t.Run("fault: an error from outside the library", func(t *testing.T) {
		assert.ErrorIs(t, vegaFault(errors.New("something else entirely")), ErrBackendFault)
	})
}

func TestLongfellowStatusesAreSplitIntoFaultsAndRefusals(t *testing.T) {
	faults := map[string]int32{
		"a circuit that would not load":    zknative.StatusBadCircuit,
		"a circuit this build lacks":       zknative.StatusUnsupportedCircuit,
		"a prover status on a verify call": zknative.StatusProverFailure,
		"a panic at the FFI boundary":      zknative.StatusInternalPanic,
		"a status this code has not seen":  -42,
	}
	for name, status := range faults {
		t.Run("fault: "+name, func(t *testing.T) {
			err := longfellowFault(&zknative.Error{Call: "nymauth_verify", Status: status})
			assert.ErrorIs(t, err, ErrBackendFault)
			assert.Contains(t, err.Error(), "nymauth_verify")
		})
	}

	refusals := map[string]int32{
		"a statement that does not hold": zknative.StatusNotSatisfied,
		"a refused proof":                zknative.StatusProofRefused,
		"a credential it could not read": zknative.StatusMalformedCredential,
		"an input it could not parse":    zknative.StatusInvalidInput,
	}
	for name, status := range refusals {
		t.Run("refusal: "+name, func(t *testing.T) {
			err := longfellowFault(&zknative.Error{Call: "nymauth_verify", Status: status})
			assert.NotErrorIs(t, err, ErrBackendFault)
		})
	}

	t.Run("fault: an error from outside the library", func(t *testing.T) {
		assert.ErrorIs(t, longfellowFault(errors.New("something else entirely")), ErrBackendFault)
	})
}
