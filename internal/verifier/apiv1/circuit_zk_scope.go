package apiv1

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/internal/nymauth"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/sirosfoundation/siros-vc/pkg/sdjwtvc"
)

// verifyCircuitZkScope verifies one scope answered in the circuit_zk
// format, and returns it as a credential for the scope cache.
//
// It is a separate path from the format switch below rather than a
// case in it, for a concrete reason: every other format's
// presentation is a STRING, and the shared extraction takes
// vpTokens[0] accordingly. A circuit_zk presentation is an object, and
// its validation needs the raw bytes - a repeated member or handle
// cannot be seen after decoding. Routing it through the string path
// would mean re-encoding the object, and re-encoded bytes are exactly
// the ones a duplicate check can no longer see.
//
// The REQUEST decides that this path is taken, never the response:
// the DCQL credential query says the format is circuit_zk. A wallet
// does not get to choose which format answers a scope.
// zkpReqError renders what verifyCircuitZkScope returns for the HTTP
// layer, and logs it at the level it deserves.
//
// A REFUSAL is the wallet's business: a 4xx carrying a stable code, at
// WARN. Anything else is this verifier failing to do its job - a missing
// build tag, an absent trust evaluator, a circuit that will not load -
// and stays an unclassified 5xx at ERROR, because a wallet author told
// "your presentation is bad" would go looking for a defect that is not
// theirs.
//
// A shape refusal keeps the shared validator's own reason code rather
// than being renamed here, so the vocabulary a wallet sees is the one
// the matcher vectors publish.
func (c *Client) zkpReqError(scope string, what string, err error, fields ...any) error {
	refusal, isRefusal := zkpReqRefusalFrom(err)
	if !isRefusal {
		if shape, isShape := zkpReqShapeRefusal(err); isShape {
			refusal, isRefusal = shape, true
		}
	}
	if !isRefusal {
		c.log.Error(err, what, append([]any{"scope", scope}, fields...)...)
		return zkpReqFault()
	}
	// cause, because detail is what the WALLET is told and the two are
	// not the same thing. zkp_req_proof_did_not_verify covers both a
	// proof the library read and rejected and one the binding refused
	// on its own guards - empty, or past the ABI's size cap - and the
	// detail names only the handle, so without the cause an operator
	// cannot tell whether a circuit ever saw the proof. The refusal has
	// carried it for exactly this all along; nothing printed it.
	//
	// Server-side only: this is a log line, not the response, so the
	// public answer is unchanged.
	logged := append([]any{"scope", scope, "code", refusal.Code, "detail", refusal.Detail}, fields...)
	if refusal.Err != nil {
		logged = append(logged, "cause", refusal.Err.Error())
	}
	c.log.Warn(what, logged...)
	return refusal.HTTPError()
}

// CodeZkpReqVerifierFault is the title a zkp_req verifier fault carries.
//
// A code of its own rather than a bare 500, so an operator reading an
// access log can tell "this verifier could not do its job" from the
// 500s that belong to everything else in the process.
const CodeZkpReqVerifierFault = "zkp_req_verifier_fault"

// zkpReqFault is what a verifier fault returns to the HTTP layer.
//
// An EXPLICIT 500, because the status would otherwise be guessed from
// the error's text. The error that reaches the handler goes through
// helpers.inferStatusFromErrorString, which reads words: a wrapped
// trust-service failure carrying "authentication" becomes 401 and one
// carrying "malformed" becomes 400 - a verifier fault handed back as
// the wallet's, which is the one thing zkpReqError exists to prevent.
// Its default of 500 is right and the words that override it are not,
// and a fault is not the place to find out which an error chain
// happens to contain.
//
// Generic on purpose. The cause has just been logged with the scope and
// every field the caller passed; what crosses the wire says only that
// this end failed, because a fault's text is this verifier's internals
// and the caller can do nothing with it.
func zkpReqFault() *helpers.Error {
	return helpers.NewErrorDetailsWithStatus(CodeZkpReqVerifierFault,
		"the verifier could not complete this zkp_req verification", http.StatusInternalServerError)
}

func (c *Client) verifyCircuitZkScope(
	ctx context.Context,
	authCtx *cache.AuthorizationContext,
	vpResponse openid4vp.VPResponse,
	scope string,
	query openid4vp.CredentialQuery,
	dcAPI bool,
	responseURI string,
) ([]sdjwtvc.CredentialCache, CredentialFormat, error) {
	if c.zkBackends == nil {
		// Advertised as a circuit_zk verifier by its own request and
		// unable to check one. Refused rather than passed, because
		// everything upstream is real and returning no error would
		// hand it back as a verified presentation.
		return nil, "", c.zkpReqError(scope, "scope was requested as zkp_req but verifier.nym_auth is not enabled",
			fmt.Errorf("verifier.nym_auth is not enabled"))
	}

	raw, err := circuitZkRawToken(vpResponse, query.ID)
	if err != nil {
		return nil, "", c.zkpReqError(scope, "no zkp_req presentation for scope", err, "query_id", query.ID)
	}

	request := c.circuitZkRequestFor(authCtx, query)
	presentations, err := openid4vp.ReadZkpReqResponse(raw, request)
	if err != nil {
		return nil, "", c.zkpReqError(scope, "zkp_req presentation refused", err, "query_id", query.ID)
	}

	channel := circuitZkChannelFor(dcAPI)
	if err := checkCircuitZkResponseMode(channel, authCtx); err != nil {
		return nil, "", c.zkpReqError(scope, "zkp_req response mode refused", err, "channel", channel)
	}

	// Through zkpReqError, not returned raw: a raw error leaves the
	// status to be inferred from its text, and these carry a trust
	// service's, a session's and a configuration's words. zkpReqError
	// still finds a refusal inside any of those chains if one is there,
	// so a 4xx that belongs to the wallet is not turned into a 500 on
	// the way.
	thumbprint, err := c.readerKeyThumbprint(ctx, authCtx, scope)
	if err != nil {
		return nil, "", c.zkpReqError(scope, "no reader key thumbprint for the zkp_req session transcript", err)
	}
	origin := ""
	if dcAPI {
		if origin, err = c.dcAPIOriginFor(authCtx); err != nil {
			return nil, "", c.zkpReqError(scope, "cannot determine the DC API origin for the zkp_req session transcript", err)
		}
	}

	session, err := c.circuitZkSessionFor(authCtx, channel, origin, authCtx.ClientID, authCtx.Nonce,
		responseURI, query.Meta.DoctypeValue, thumbprint)
	if err != nil {
		return nil, "", c.zkpReqError(scope, "cannot build the zkp_req session transcript", err, "dc_api", dcAPI)
	}

	input := verifier.PresentationRequest{
		Query: query, Offer: request, ClientID: authCtx.ClientID,
		Transcript: session.Transcript, VerifierInput: session.VerifierInput, Now: time.Now(),
	}
	return c.verifyCircuitProofs(ctx, scope, input, presentations)
}

type circuitZkBackend struct {
	format CredentialFormat
	verify verifier.PresentationBackend
}

func (c *Client) authorizeDocumentSigner(ctx context.Context, der []byte, docType string, now time.Time) error {
	_, err := c.circuitZkIssuerKey(ctx, openid4vp.ZkpPresentation{IssuerKeySet: [][]byte{der}}, docType, now)
	return err
}

func (c *Client) registerCircuitBackends() {
	c.zkBackends = make(map[string]circuitZkBackend)
	for _, entry := range c.cfg.Verifier.NymAuth.Circuits.Allow {
		c.zkBackends[entry.SystemID] = circuitZkBackend{FormatMDocZK, c.verifyNativeCircuit}
	}
	skew, maxAge := c.circuitZkTolerance()
	for id, backend := range c.nymAuthCircuits.Pinned() {
		c.zkBackends[id] = circuitZkBackend{FormatZkpReq, verifier.NewLongfellowV2(backend, c.cfg.Verifier.NymAuth.VerifierID, skew, maxAge, c.authorizeDocumentSigner)}
	}
}

func (c *Client) verifyCircuitProofs(ctx context.Context, scope string, input verifier.PresentationRequest, presentations []openid4vp.EncodedZkpPresentation) ([]sdjwtvc.CredentialCache, CredentialFormat, error) {
	credentials := make([]sdjwtvc.CredentialCache, 0, len(presentations))
	var format CredentialFormat
	for _, proof := range presentations {
		id := proof.SystemID()
		backend, ok := c.zkBackends[id]
		if !ok || !slices.Contains(input.Offer.OfferedSystemIDs, id) || (format != "" && format != backend.format) {
			err := &openid4vp.ZkpReqResponseError{Reason: openid4vp.ReasonSystemIDNotOffered, Detail: "presentation has no matching offered backend"}
			return nil, "", c.zkpReqError(scope, "zkp_req presentation refused", err)
		}
		result, err := backend.verify(ctx, input, proof)
		if errors.Is(err, verifier.ErrProofRejected) {
			err = refuseZkpReq(CodeZkpReqProofDidNotVerify, "the nym_auth presentation was refused", err)
		}
		if err != nil {
			return nil, "", c.zkpReqError(scope, "zkp_req proof did not verify", err, "system_id", id)
		}
		if result.SystemID != id {
			return nil, "", c.zkpReqError(scope, "zkp_req backend mismatch", errors.New("verified a different system"))
		}
		credential, err := circuitZkCredential(scope, openid4vp.ZkpPresentation{
			SystemID: id, HasProofTime: result.ProofTime != "", ProofTimeText: result.ProofTime, Satisfied: result.Satisfied,
		}, result.Pseudonyms)
		if err != nil {
			return nil, "", c.zkpReqError(scope, "invalid zkp_req claim mapping", err)
		}
		if result.ReqSet != nil {
			if _, collision := credential.Credential["req_set"]; collision {
				return nil, "", c.zkpReqError(scope, "invalid zkp_req claim mapping", errors.New("reserved req_set"))
			}
			credential.Credential["req_set"] = *result.ReqSet
			credential.Claims = mapToDisclosers(credential.Credential)
		}
		credentials = append(credentials, credential)
		format = backend.format
	}
	c.log.Info("zkp_req presentation verified", "scope", scope, "presentations", len(presentations), "doc_type", input.Query.Meta.DoctypeValue)
	return credentials, format, nil
}

func (c *Client) verifyNativeCircuit(ctx context.Context, in verifier.PresentationRequest, proof openid4vp.EncodedZkpPresentation) (verifier.VerifiedPresentation, error) {
	var empty verifier.VerifiedPresentation
	presentation, err := proof.Validate(in.Offer)
	if err != nil {
		return empty, err
	}
	session := circuitZkSession{Transcript: in.Transcript, DocType: in.Query.Meta.DoctypeValue, VerifierInput: in.VerifierInput}
	session.Now, err = c.circuitZkProofTime(presentation, in.Now)
	if err != nil {
		return empty, err
	}
	session.NowSource = proofTimeSource
	key, err := c.circuitZkIssuerKey(ctx, presentation, session.DocType, in.Now)
	if err != nil {
		return empty, err
	}
	verified, err := c.verifyCircuitZkPresentation(ctx, presentation, session, in.Query.Req, key)
	if err != nil {
		return empty, err
	}
	c.log.Info("zkp_req proof verified", "system_id", presentation.SystemID, "issuer_key", issuerKeyThumbprint(key),
		"t", session.Now.UTC().Format(openid4vp.ProofTimeLayout), "t_source", session.NowSource)
	return verifier.VerifiedPresentation{SystemID: presentation.SystemID, ProofTime: presentation.ProofTimeText, Satisfied: presentation.Satisfied, Pseudonyms: verified}, nil
}

// checkCircuitZkResponseMode refuses a redirect presentation whose
// response was not encrypted.
//
// Over a redirect the response travels to response_uri through
// whatever the holder's browser and network are, so nym_auth requires
// direct_post.jwt: the pseudonym is a stable identifier for a person
// across that verifier's sessions, and sending one in the clear hands
// it to anything on the path.
//
// The transcript builder refuses this too - its thumbprint is
// required, and an unencrypted response has none - but it refuses it
// as "the reader key thumbprint is 0 bytes", which reads as a
// plumbing failure rather than as the configuration mistake it is.
// Checked here so the message names the actual problem.
//
// The DC API channel is deliberately not checked: a response returned
// inside navigator.credentials.get never crosses the network, and its
// handover takes a null thumbprint for exactly that case.
//
// Drafted against nym_auth_rulebook#9, which is an UNMERGED draft -
// cited for where the reasoning is written down, not as text that
// must exist. The enforceable part of it is in the shared vectors: a
// null thumbprint is in rejects_redirect.
func checkCircuitZkResponseMode(channel circuitZkChannel, authCtx *cache.AuthorizationContext) error {
	if channel != channelOpenID4VP {
		return nil
	}
	if authCtx == nil {
		return errors.New("zkp_req: no session for this presentation, so its response mode cannot be established")
	}
	if authCtx.ResponseMode != openid4vp.ResponseModeDirectPostJWT {
		// A CLASSIFIED refusal, not a bare error. What a caller needs
		// here is the name of the mode nym_auth requires over a
		// redirect and the reason - and an unclassified error reaches
		// the wire as a generic fault with that sentence dropped,
		// since a fault's text is this verifier's internals and is
		// deliberately not published. This one is not internals: it
		// says which response mode to use.
		return refuseZkpReq(CodeZkpReqResponseModeInsecure,
			fmt.Sprintf("this presentation arrived by redirect with response_mode %q; nym_auth requires %q there, "+
				"because a pseudonym sent to response_uri in the clear is readable by anything on the path",
				authCtx.ResponseMode, openid4vp.ResponseModeDirectPostJWT), nil)
	}
	return nil
}

// circuitZkCredential renders a verified presentation as claims.
//
// Only the pseudonyms the native verifier RETURNED, keyed by the
// handle the request chose, plus the handles whose predicate the
// proof asserts. The claimed values from the response are not here:
// they were the input to the check and mean nothing on their own.
//
// base64url because a pseudonym is 32 opaque bytes and every other
// binary value we publish is spelled that way.
//
// Refused rather than rendered when a handle is one of the names this
// function writes for itself. The handles are the verifier's own
// configuration, so this is an operator's mistake and not a wallet's -
// but writing the results after the metadata let a handle named
// circuit_id publish `circuit_id: true` and a pseudonym named
// proof_system replace the proof system with 32 bytes of pseudonym,
// and every consumer downstream reads those two to decide what it is
// looking at. Config load refuses the same thing by name, so this is
// the second of two doors rather than the only one; dropping the
// colliding result instead would publish a credential missing a result
// the request asked for, with nothing saying so.
func circuitZkCredential(scope string, presentation openid4vp.ZkpPresentation, verified map[string][]byte) (sdjwtvc.CredentialCache, error) {
	for _, handle := range slices.Sorted(maps.Keys(verified)) {
		if nymauth.ReservedClaim(handle) {
			return sdjwtvc.CredentialCache{}, fmt.Errorf("req handle %q is one of the claims a verified presentation already carries (%v)", handle, nymauth.ReservedClaims())
		}
	}
	for _, handle := range presentation.Satisfied {
		if nymauth.ReservedClaim(handle) {
			return sdjwtvc.CredentialCache{}, fmt.Errorf("req handle %q is one of the claims a verified presentation already carries (%v)", handle, nymauth.ReservedClaims())
		}
	}
	claims := map[string]any{
		nymauth.ClaimCircuitID: presentation.SystemID,
	}
	// circuit_id names the catalog entry the proof was made for;
	// proof_system names the library that checks it, and they are
	// different strings - urn:circuits:vega:nym_auth:v1 against
	// vega-v1. Publishing the id under both names told every consumer
	// that the proof system was the circuit, which is the one thing
	// this claim exists to say otherwise. Omitted rather than guessed
	// for a system id this build cannot map, since a wrong proof system
	// is worse than a missing one.
	if proofSystem, known := nymauth.ProofSystem(presentation.SystemID); known {
		claims[nymauth.ClaimProofSystem] = proofSystem
	}
	if presentation.HasProofTime {
		// The T the proof was checked against, as the prover spelled
		// it. Published because a consumer comparing two pseudonyms
		// may need to know how old each one's proof is.
		claims[nymauth.ClaimProofTime] = presentation.ProofTimeText
	}
	for handle, pseudonym := range verified {
		claims[handle] = base64.RawURLEncoding.EncodeToString(pseudonym)
	}
	for _, handle := range presentation.Satisfied {
		claims[handle] = true
	}
	return sdjwtvc.CredentialCache{
		Scope:      scope,
		Credential: claims,
		Claims:     mapToDisclosers(claims),
	}, nil
}
