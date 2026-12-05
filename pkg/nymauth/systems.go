package nymauth

import "fmt"

// Proof systems a nym_auth circuit build can belong to, named by the
// system_id a presentation states.
//
// These are the catalog ALIASES, not the catalog ids and not the
// proofSystem names: the zk-circuits catalog gives each nym_auth mdoc
// entry an alias of this form, and that is what travels on the wire in
// zkp_req's "system_id" and in a Verifier's advertised
// system_id_values. The catalog's own id (nymauth-vega-mdoc-v1) and
// its proofSystem (vega-v1) are different strings for different jobs.
//
// The SD-JWT entries carry no alias yet, so there is nothing to name
// here for them - see
// https://github.com/SUNET/vc/issues/852.
const (
	SystemLongfellowNymAuth = "urn:circuits:longfellow:nym_auth:v1"
	SystemVegaNymAuth       = "urn:circuits:vega:nym_auth:v1"
)

// Systems names every proof system this package knows a system_id for,
// in a stable order.
func Systems() []string {
	return []string{SystemLongfellowNymAuth, SystemVegaNymAuth}
}

// CheckSystemID refuses a system_id that is not one of the above.
//
// Refused rather than passed through, for the same reason an unknown
// configuration is: a system_id selects which circuit library checks
// the proof, and a value this build cannot map to one is a statement
// about a verifier that does not exist here. Letting it through would
// defer the failure to the first presentation, where an operator sees
// a refused proof and no reason to suspect the configuration.
func CheckSystemID(systemID string) error {
	switch systemID {
	case SystemLongfellowNymAuth, SystemVegaNymAuth:
		return nil
	case "":
		return fmt.Errorf("nymauth: no system_id; it names the proof system a circuit belongs to, one of %v", Systems())
	default:
		return fmt.Errorf("nymauth: %q is not a nym_auth system_id; known ones are %v", systemID, Systems())
	}
}

// Proof systems a nym_auth circuit build is checked by, named the way
// the zk-circuits catalog names them in a entry's proofSystem field.
//
// A system_id says which catalog entry a presentation was made for; a
// proof system says which library checks it, and several circuits can
// share one. They are advertised separately - system_id_values and
// proof_system_values in a Verifier's zkp_req format - so the two have
// to be nameable apart from each other here as well.
const (
	ProofSystemLongfellow = "longfellow-libzk-v1"
	ProofSystemVega       = "vega-v1"
)

// ProofSystem is the proof system the given system_id's circuit
// belongs to, and whether this build knows the system_id at all.
//
// False for an unknown system_id rather than a guess: the answer
// decides whether a presentation is one the request offered, and a
// wrong one there either refuses a wallet that did as it was told or
// accepts a proof system the verifier never advertised.
func ProofSystem(systemID string) (string, bool) {
	switch systemID {
	case SystemLongfellowNymAuth:
		return ProofSystemLongfellow, true
	case SystemVegaNymAuth:
		return ProofSystemVega, true
	default:
		return "", false
	}
}

// ProofSystems names every proof system this package knows, in the
// same order as Systems().
func ProofSystems() []string {
	return []string{ProofSystemLongfellow, ProofSystemVega}
}
