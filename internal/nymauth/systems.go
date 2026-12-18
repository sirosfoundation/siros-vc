package nymauth

import (
	"fmt"

	nymv2 "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"
)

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
// https://github.com/sirosfoundation/siros-vc/issues/852.
const (
	SystemLongfellowNymAuth = "urn:circuits:longfellow:nym_auth:v1"
	SystemVegaNymAuth       = "urn:circuits:vega:nym_auth:v1"
)

// Systems lists the configurable circuit builds. Content-addressed builds
// register separately from the wallet-core catalogue.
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
		return PinnedBackend(systemID)
	}
}

// PinnedBackend resolves the content-addressed systems supplied by wallet-core.
func PinnedBackend(systemID string) (string, bool) {
	c, ok := nymv2.Lookup(systemID)
	return c.Backend, ok
}

// ProofSystems names every configurable proof system this package knows, in the
// same order as Systems().
func ProofSystems() []string {
	return []string{ProofSystemLongfellow, ProofSystemVega}
}

// The stored attestation a nym_auth circuit proves over, named the way
// zkp_req's meta.source_format names it.
//
// Spelled here rather than taken from pkg/openid4vp because this package
// is a leaf: it describes the circuits, and the wire format names the
// same thing in openid4vp.SourceFormatMsoMdoc.
const SourceFormatMsoMdoc = "mso_mdoc"

// SourceFormat is the stored attestation the given system_id's circuit
// is made over, and whether this build knows the system_id at all.
//
// Every circuit this build verifies is an mdoc circuit. bbs_cd is a
// source format the request side can name, and no circuit here proves
// over one, so a request that asks for bbs_cd must not be answerable by
// one of these - which is what the false second result is for at the
// call site.
func SourceFormat(systemID string) (string, bool) {
	if _, ok := ProofSystem(systemID); ok {
		return SourceFormatMsoMdoc, true
	}
	return "", false
}

// Claim names a verified nym_auth presentation is published under,
// beside the results of the request's own req handles.
//
// A req handle names the claim its result is written to, and the
// handles are the verifier's own configuration, so a handle spelled
// like one of these would overwrite the metadata rather than sit beside
// it: an age_check returning under "circuit_id" would publish
// circuit_id: true, and a pseudonym under "proof_system" would replace
// the proof system's name with 32 bytes of pseudonym. Every consumer
// downstream reads those two claims to decide what it is looking at.
const (
	ClaimCircuitID   = "circuit_id"
	ClaimProofSystem = "proof_system"
	// ClaimProofTime is published for a presentation that carries a
	// proof_time, so a consumer comparing two pseudonyms can tell how old
	// each one's proof is.
	ClaimProofTime = "proof_time"
)

// ReservedClaims names every claim a verified presentation writes for
// itself, in a stable order.
func ReservedClaims() []string { return []string{ClaimCircuitID, ClaimProofSystem, ClaimProofTime} }

// ReservedClaim reports whether handle would land on one of them.
func ReservedClaim(handle string) bool {
	return handle == ClaimCircuitID || handle == ClaimProofSystem || handle == ClaimProofTime
}
