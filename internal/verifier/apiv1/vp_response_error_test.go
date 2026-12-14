package apiv1

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/httphelpers"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sentence VPResponse.UnmarshalJSON writes for a credential query
// answered with an empty array - which is how a zkp_req presentation list
// with nothing in it arrives.
const emptyPresentationArray = `vp_token["q"]: no token`

// An Authorization Response this verifier cannot parse is the wallet's
// business, so it is a named 400.
//
// Unclassified it was neither: the generic inference reads the error
// text, "token" maps to 401, and the renderer supplies
// "internal_server_error" where there is no title - so a wallet that sent
// an empty presentation array was told it was unauthorized by a verifier
// that had crashed.
func TestAnUnparseableAuthorizationResponseIsAClassifiedBadRequest(t *testing.T) {
	parse := errors.New(emptyPresentationArray)

	var details *helpers.Error
	require.ErrorAs(t, vpResponseParseError(parse), &details)
	assert.Equal(t, "invalid_request", details.Title)
	assert.Equal(t, http.StatusBadRequest, details.HTTPStatus)
	assert.Contains(t, details.Error(), "no token", "the parser's own sentence is what tells the wallet what to fix")

	// What the same error answers with no classification on it, which is
	// what this endpoint returned before.
	assert.Equal(t, http.StatusUnauthorized, httphelpers.StatusCode(context.Background(), parse),
		"the generic inference reads the word token out of the parser's sentence")
	assert.Equal(t, http.StatusBadRequest, httphelpers.StatusCode(context.Background(), vpResponseParseError(parse)))
}
