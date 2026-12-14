package apiv1

import (
	"net/http"

	"github.com/sirosfoundation/siros-vc/pkg/helpers"
)

// vpResponseParseError classifies an Authorization Response this verifier
// cannot parse.
//
// 400, and named: the response is the thing being judged, and a
// judgement is not a server fault. Unclassified, it was neither - the
// generic status inference reads the error TEXT, and the parser says
// things like `vp_token["q"]: no token`. "token" maps to 401, and with
// no title the renderer supplies "internal_server_error", so a wallet
// that sent an empty presentation array was told it was unauthorized by
// a verifier that had crashed. Both halves are wrong, and a wallet
// author reading them goes looking for a defect that is not theirs.
//
// The parser's own sentence is carried through. It describes the shape
// of the response the wallet just sent and names no holder data: an
// unparseable response has not been decoded far enough to hold any.
func vpResponseParseError(err error) error {
	return helpers.NewErrorDetailsWithStatus("invalid_request",
		"the OpenID4VP Authorization Response could not be parsed: "+err.Error(),
		http.StatusBadRequest)
}
