package apiv1

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth"
	"github.com/sirosfoundation/siros-vc/pkg/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
)

// ErrCircuitZkNotBuilt is what every build without the "zknative" tag
// returns for a circuit_zk presentation.
//
// A refusal and not a pass. Everything upstream - the request's own
// checks, the response's shape, its binding to the offer - is real and
// has already run by the time this is reached, so returning nil would
// hand all of that back as a verified proof that nothing looked at.
var ErrCircuitZkNotBuilt = errors.New("zkp_req: this verifier was built without the zknative tag, so no nym_auth proof can be checked")

// circuitZkSession is everything the verification needs that comes
// from THIS VERIFIER's own session, resolved before any part of the
// response is read.
//
// Gathered into one value so that the native half receives no raw
// response bytes at all beyond the proof and the claimed pseudonym:
// every public input it passes to the circuit is one of these.
type circuitZkSession struct {
	// Transcript is the SessionTranscript the proof is bound to.
	Transcript []byte
	// DocType is the credential type the challenge binds to.
	DocType string
	// VerifierInput is SHA-256 of the configured BARE verifier_id.
	VerifierInput [32]byte

	// Now is T, the timestamp bound into the proof's public inputs.
	//
	// NOT a free-running clock reading, despite the name. The circuit
	// binds all 20 bytes of YYYY-MM-DDThh:mm:ssZ bit by bit
	// (hash_public_base in zk-cred-longfellow's src/nymauth/mod.rs),
	// so the prover and this verifier must use the SAME second or the
	// public inputs differ and the proof cannot verify.
	Now time.Time

	// NowSource records where Now came from, for the log line.
	NowSource string
}

// proofTimeSource names T's origin in a log line. There is one: the
// prover supplies it in the presentation.
const proofTimeSource = "presentation proof_time"

// circuitZkProofTime takes T from the presentation and checks it
// against this verifier's clock.
//
// T is the PROVER'S, per rulebook v0.4. That is not a weakening: the
// circuit binds all 20 bytes of T into its public inputs, so prover
// and verifier must use the same second, and only the prover knows
// which second it proved at. What makes a prover-supplied value safe
// is the window - without one a holder could replay a proof made long
// ago, against a credential since revoked, or one made with a clock
// set forward.
//
// REFUSED rather than clamped. Clamping would verify against a T the
// prover did not use, which cannot succeed and would then report the
// wrong reason for the failure.
func (c *Client) circuitZkProofTime(presentation openid4vp.ZkpPresentation, now time.Time) (time.Time, error) {
	if !presentation.HasProofTime {
		// Unreachable for mso_mdoc, which the response validator
		// makes it required for. Kept because a proof checked against
		// a guessed T is not checked.
		return time.Time{}, refuseZkpReq(CodeZkpReqProofTimeMissing,
			"the presentation carries no proof_time, so there is no T to verify against", nil)
	}
	skew, maxAge := c.circuitZkTolerance()
	if err := openid4vp.CheckProofTimeTolerance(presentation.ProofTime, now, skew, maxAge); err != nil {
		// The deviation and the limit are in the detail on purpose:
		// without them a wallet cannot tell a clock that is wrong from
		// a proof that is stale, and both arrive here.
		return time.Time{}, refuseZkpReq(CodeZkpReqProofTimeOutOfRange,
			fmt.Sprintf("proof_time %s is outside this verifier's window (skew %s into the future, %s of age)",
				presentation.ProofTimeText, skew, maxAge), err)
	}
	return presentation.ProofTime, nil
}

// circuitZkTolerance is the configured window, or the shared
// recommendation when a deployment has not chosen.
//
// The recommendation rather than something invented here: a verifier
// that has not thought about it should behave the way every other
// implementation assumes it does.
func (c *Client) circuitZkTolerance() (skew, maxAge time.Duration) {
	skew, maxAge = openid4vp.RecommendedSkew, openid4vp.RecommendedMaxAge
	if c.cfg == nil || c.cfg.Verifier == nil {
		return skew, maxAge
	}
	if configured := c.cfg.Verifier.NymAuth.ProofTimeSkewSeconds; configured > 0 {
		skew = time.Duration(configured) * time.Second
	}
	if configured := c.cfg.Verifier.NymAuth.ProofTimeMaxAgeSeconds; configured > 0 {
		maxAge = time.Duration(configured) * time.Second
	}
	return skew, maxAge
}

// circuitZkRequestFor builds the response-side request from the
// verifier's own DCQL query and the system ids this session offered.
//
// The offered circuit ids and proof systems come from the verifier's
// own side of the exchange and never from anything in the response. A
// session that offered neither list offered nothing, and
// ValidateCircuitZkResponse then refuses every response, which is the
// intended reading: a circuit this verifier never named is not one it
// can decide it trusts after seeing a proof from it.
//
// From the SESSION where it recorded what it offered, and from
// verifier.preferred_vp_formats.zkp_req only when it did not. The
// configuration is what the node holds NOW; a presentation answers
// what the request object said THEN. On a rolling deployment those
// differ, and reading the live config would refuse a wallet that
// proved with exactly the circuit it was offered - reported as a
// wallet problem, by the node that changed its mind.
//
// The fallback is not a safety valve but a migration: a session opened
// before the field existed has nothing recorded, and the behaviour it
// had is the behaviour it keeps. See
// AuthorizationContext.OfferedZkpReqSystemIDs.
func (c *Client) circuitZkRequestFor(authCtx *cache.AuthorizationContext, query openid4vp.CredentialQuery) openid4vp.ZkpReqRequest {
	request := openid4vp.ZkpReqRequest{
		QueryID:  query.ID,
		Items:    query.Req,
		Multiple: query.AllowsMultiple(),
		// From the REQUEST's own meta: proof_time is required for
		// mso_mdoc, because every approved circuit there checks the
		// MSO validity period.
		SourceFormat: query.Meta.SourceFormat,
	}
	if authCtx != nil && authCtx.OfferedZkpReqSystemIDs != nil {
		request.OfferedSystemIDs = offeredZkpReqIntersection(
			authCtx.OfferedZkpReqSystemIDs, authCtx.OfferedZkpReqProofSystems, request.SourceFormat)
		return request
	}
	request.OfferedSystemIDs = offeredZkpReqIntersection(
		c.offeredZkpReqSystemIDs(), c.offeredZkpReqProofSystems(), request.SourceFormat)
	return request
}

// offeredZkpReqIntersection is the system ids a response may actually
// name: those the offer listed whose proof system the offer also
// listed, and whose circuits prove over the attestation format this
// request asked for.
//
// Two filters are advertised, system_id_values and
// proof_system_values, and a presentation has to satisfy both. Only
// the first was ever enforced, so an offer of
// `proof_system_values: []` - which permits no proof system at all -
// accepted any proof whose system id was listed.
//
// meta.source_format is the third. It reached the response side only as
// "is proof_time required", and never restricted which circuit could
// answer - so a request for source_format bbs_cd was satisfied by an
// mdoc proof that carried a proof_time, and the verifier published a
// proof over an attestation format it had not asked for. The attestation
// a proof is made over is the request's statement, like the rest of
// meta, so it belongs in the same place the other two offers are made
// to mean something.
//
// Intersecting here rather than at the membership check keeps the
// check itself a single statement about one list, and keeps what was
// ADVERTISED recorded separately on the session from what it comes to
// mean, so a refusal can still be explained from the stored context.
//
// A nil proofSystems is an offer that named no proof-system filter,
// which filters nothing - not an offer of none. An empty non-nil one
// is an offer of none, and leaves nothing. An empty sourceFormat is a
// request that constrained no attestation format, which filters
// nothing in the same way; it cannot come from a response, since
// meta is the verifier's own. A system id this build cannot map
// cannot be shown to satisfy either filter, so it does not survive one.
func offeredZkpReqIntersection(systemIDs, proofSystems []string, sourceFormat string) []string {
	if proofSystems == nil && sourceFormat == "" {
		return systemIDs
	}
	offered := make([]string, 0, len(systemIDs))
	for _, systemID := range systemIDs {
		proofSystem, known := nymauth.ProofSystem(systemID)
		if !known {
			continue
		}
		if proofSystems != nil && !slices.Contains(proofSystems, proofSystem) {
			continue
		}
		if sourceFormat != "" {
			format, mapped := nymauth.SourceFormat(systemID)
			if !mapped || format != sourceFormat {
				continue
			}
		}
		offered = append(offered, systemID)
	}
	return offered
}

// offeredZkpReqSystemIDs is the zkp_req system id list this node's
// configuration offers, recorded on a session when its request object is
// built so that verification can read it back unchanged.
//
// Never nil, which is the point: a session being opened now records
// what it offered even when that is nothing, and nil is left to mean
// one thing only - a session opened before the field existed, which
// falls back to the configuration.
//
// Returning nil for an unconfigured node made those two cases the same
// string of bytes on a stored context. A session that offered nothing
// then read back as a pre-migration session, and a replica that had
// since been configured with a system would verify against its own
// configuration a presentation this session never offered - the exact
// failure the field exists to prevent, reachable without any wallet
// doing anything unusual.
func (c *Client) offeredZkpReqSystemIDs() []string {
	formats := c.cfg.Verifier.PreferredVPFormats
	if formats == nil || formats.ZkpReq == nil {
		return []string{}
	}
	if formats.ZkpReq.SystemIDValues == nil {
		return []string{}
	}
	return formats.ZkpReq.SystemIDValues
}

// offeredZkpReqProofSystems is the zkp_req proof-system list this
// node's configuration offers, recorded on a session beside the system
// ids for the same reason.
//
// nil when the configuration names no proof-system filter, which is
// what "filter by system id alone" has to look like, and is why this
// one keeps the nil that offeredZkpReqSystemIDs no longer returns: an
// absent filter and an empty one are opposite instructions, and only
// an absent one may be read as permissive.
func (c *Client) offeredZkpReqProofSystems() []string {
	formats := c.cfg.Verifier.PreferredVPFormats
	if formats == nil || formats.ZkpReq == nil {
		return nil
	}
	return formats.ZkpReq.ProofSystemValues
}

// circuitZkRawToken returns the whole vp_token ENVELOPE, as it
// arrived, having checked that it carries an entry for this query.
//
// The envelope and not the entry, because the validator checks the
// envelope too - its shape, and a repeated query id - and handing it
// one entry would drop those checks and give it an array where it
// expects a map.
//
// Raw, because the validation has to run on the text: a repeated
// member or a repeated result handle cannot be seen after decoding,
// since Go keeps the last of a repeated key and discards the other
// without a word.
func circuitZkRawToken(vpResponse openid4vp.VPResponse, queryID string) (json.RawMessage, error) {
	if entry, found := vpResponse.VPTokenRaw[queryID]; !found || len(entry) == 0 {
		return nil, refuseZkpReq(CodeZkpReqNoPresentation,
			fmt.Sprintf("the response carries no presentation for credential query %q", queryID), nil)
	}
	if len(vpResponse.VPTokenEnvelope) == 0 {
		return nil, refuseZkpReq(CodeZkpReqNoPresentation, "the response carries no vp_token to validate", nil)
	}
	return vpResponse.VPTokenEnvelope, nil
}

// circuitZkChannel names how a presentation reached this verifier.
//
// The channel decides the SessionTranscript, and the transcript is
// what the proof is bound to - so this is not a detail. A wallet only
// ever built one of them, and verifying against the other produces an
// opaque proof failure rather than a legible wiring error (the same
// trap as SUNET/vc#652 and #655 on the mdoc ZK path).
type circuitZkChannel string

const (
	// channelDCAPI is a response returned inside a
	// navigator.credentials.get call.
	channelDCAPI circuitZkChannel = "dc_api"
	// channelOpenID4VP is a response POSTed to response_uri by a
	// wallet reached through request_uri - a scanned QR, typically.
	channelOpenID4VP circuitZkChannel = "openid4vp"
)

// circuitZkTranscriptBuilder builds the SessionTranscript for one
// channel.
type circuitZkTranscriptBuilder func(origin, clientID, nonce, responseURI string, readerThumbprint []byte) ([]byte, error)

// circuitZkTranscripts is the per-channel transcript builder.
//
// Both handovers the nym_auth circuits define: the DC API one (SPEC
// section 3) and the redirect one (OpenID4VP 1.0 appendix B.2.6.1),
// each with its own arm of the shared challenge vectors - derive and
// derive_redirect. Neither is built here from a reading of the
// specification; both are checked byte-for-byte against those
// vectors, because a transcript this verifier invented and a prover
// did not would surface as a failed proof rather than as a wiring
// error.
//
// A channel with no entry is refused, which is the point of the
// table: nothing else in this file knows which channels exist.
var circuitZkTranscripts = map[circuitZkChannel]circuitZkTranscriptBuilder{
	channelDCAPI: func(origin, _, nonce, _ string, readerThumbprint []byte) ([]byte, error) {
		return verifier.MdocSessionTranscript(origin, nonce, readerThumbprint)
	},
	channelOpenID4VP: func(_, clientID, nonce, responseURI string, readerThumbprint []byte) ([]byte, error) {
		return verifier.MdocSessionTranscriptRedirect(clientID, nonce, responseURI, readerThumbprint)
	},
}

// circuitZkChannelFor names the channel a response arrived through.
func circuitZkChannelFor(dcAPI bool) circuitZkChannel {
	if dcAPI {
		return channelDCAPI
	}
	return channelOpenID4VP
}

// circuitZkSessionFor resolves the verifier's own inputs.
//
// A channel with no transcript builder is refused, which is the
// fail-closed half of the table above: verifying it would mean
// constructing a transcript nothing signed, and reporting the
// inevitable mismatch as a bad proof rather than as the wrong channel.
func (c *Client) circuitZkSessionFor(authCtx *cache.AuthorizationContext, channel circuitZkChannel, origin, clientID, nonce, responseURI, docType string, readerThumbprint []byte) (circuitZkSession, error) {
	build, supported := circuitZkTranscripts[channel]
	if !supported {
		return circuitZkSession{}, refuseZkpReq(CodeZkpReqWrongChannel,
			fmt.Sprintf("this presentation arrived over the %q channel, and the nym_auth circuits define a session "+
				"transcript only for %q; the handover for this channel is pending shared vectors", channel, channelDCAPI), nil)
	}

	transcript, err := build(origin, clientID, nonce, responseURI, readerThumbprint)
	if err != nil {
		return circuitZkSession{}, fmt.Errorf("zkp_req: %w", err)
	}

	verifierInput, err := verifier.VerifierInput(c.cfg.Verifier.NymAuth.VerifierID)
	if err != nil {
		return circuitZkSession{}, fmt.Errorf("zkp_req: verifier.nym_auth.verifier_id: %w", err)
	}

	// Now is deliberately NOT set here. T is the prover's, carried in
	// each presentation, so it belongs to the presentation and not to
	// the session - a response may legally carry several, and one
	// session-wide T would be the first presentation's imposed on the
	// rest.
	return circuitZkSession{
		Transcript:    transcript,
		DocType:       docType,
		VerifierInput: verifierInput,
	}, nil
}

// circuitZkVerifierRequest assembles the request a circuit is checked
// against, from the session and the verifier's own policy.
//
// issuerKey comes from the resolved and trusted issuer chain. Every
// other field is the verifier's. Request.Check refuses anything taken
// from the response, which is most of why it exists.
func circuitZkVerifierRequest(session circuitZkSession, issuerKey *ecdsa.PublicKey, items []openid4vp.ReqItem) (verifier.Request, error) {
	if issuerKey == nil {
		return verifier.Request{}, errors.New("zkp_req: no issuer key resolved for this presentation")
	}

	inputs := make([]verifier.CircuitInput, 0, len(items))
	for _, item := range items {
		if item.FnID == openid4vp.FunctionPseudonym {
			if err := circuitZkPseudonymVersion(item); err != nil {
				return verifier.Request{}, err
			}
			continue
		}
		if item.FnID != verifier.FunctionAgeCheck {
			// Only the predicates this build can map. A pseudonym
			// function contributes no circuit input of its own - it
			// names the configuration, which selects the build.
			continue
		}
		bounds, err := circuitZkAgeBounds(item)
		if err != nil {
			return verifier.Request{}, err
		}
		inputs = append(inputs, bounds.CircuitInput())
	}

	return verifier.Request{
		IssuerKey:          issuerKey,
		Now:                session.Now,
		Inputs:             inputs,
		SupportedFunctions: []string{verifier.FunctionAgeCheck},
		SessionTranscript:  session.Transcript,
		DocType:            session.DocType,
		VerifierInput:      session.VerifierInput,
	}, nil
}

// pseudonymVersion is the only `ver` the circuits implement.
const pseudonymVersion = 1

// circuitZkPseudonymVersion refuses a pseudonym item asking for a version
// this build does not implement.
//
// `ver` reached nothing: not the backend selection, not the public
// inputs, not the proof bytes. A request changed from ver 1 to ver 2 was
// therefore satisfied by a perfectly ordinary version-1 proof, and the
// rulebook's own unsatisfiability vector for ver 2
// (err_pseudonym_ver_2.json, expecting pseudonym_ver_unsupported) was
// vendored beside a verifier that accepted it.
//
// Checked where the request is turned into a verification, and nowhere
// else: the request BUILDER may still send any version, because sending
// a shape this build does not model is how a wallet gets tested - the
// same escape hatch the envelope offer has. What must not happen is
// checking such a request against a statement that means something else.
//
// An ABSENT ver is left alone here. The rulebook refuses that too, but it
// is the profile check's business, and this one is about not verifying
// the wrong statement rather than about completing that check.
func circuitZkPseudonymVersion(item openid4vp.ReqItem) error {
	raw, present := item.Params["ver"]
	if !present {
		return nil
	}
	version, ok := asWholeNumber(raw)
	if !ok || version != pseudonymVersion {
		return fmt.Errorf("zkp_req: pseudonym item %q asks for ver %v, and this build implements version %d; a proof of another version is indistinguishable from a version-%d one here, so the request is refused rather than checked against a statement it does not make",
			item.Return, raw, pseudonymVersion, pseudonymVersion)
	}
	return nil
}

// asWholeNumber reads a req parameter that should be an integer. JSON
// decodes one as float64 and YAML as int, and a req item reaches here
// from either.
func asWholeNumber(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		if v != math.Trunc(v) {
			return 0, false
		}
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	}
	return 0, false
}

// circuitZkAgeBounds maps an age_check req item's parameters to the
// circuits' inclusive bounds.
//
// From the REQUEST's own parameters, which this verifier sent. Taking
// them from the response would be verifying a statement the holder
// chose.
func circuitZkAgeBounds(item openid4vp.ReqItem) (verifier.AgeBounds, error) {
	check := verifier.AgeCheck{}
	for name, target := range map[string]*string{
		"ge": &check.GE,
		"gt": &check.GT,
		"le": &check.LE,
		"lt": &check.LT,
	} {
		value, present := item.Params[name]
		if !present {
			continue
		}
		text, ok := value.(string)
		if !ok {
			return verifier.AgeBounds{}, fmt.Errorf("zkp_req: the %q parameter of %q is not a string", name, item.Return)
		}
		*target = text
	}
	return check.Bounds()
}
