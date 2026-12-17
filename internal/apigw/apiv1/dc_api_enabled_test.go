package apiv1

import (
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func lookupClient(t *testing.T, dc model.APIGWDigitalCredentials) *Client {
	t.Helper()
	return &Client{
		log: logger.NewSimple("test"),
		cfg: &model.Cfg{
			Common: &model.Common{},
			APIGW:  &model.APIGW{DigitalCredentials: dc},
		},
		CredentialOfferLookupMetadata: &CredentialOfferLookupMetadata{},
	}
}

// TestOfferLookupCarriesTheDCAPISwitch. The offer page decides whether to
// install the DC API polyfill - which replaces
// navigator.credentials.create for the whole document - from this field,
// so what the operator configured has to reach it intact.
func TestOfferLookupCarriesTheDCAPISwitch(t *testing.T) {
	on, off := true, false

	for _, tc := range []struct {
		name string
		dc   model.APIGWDigitalCredentials
		want bool
	}{
		{"unset keeps issuance on", model.APIGWDigitalCredentials{}, true},
		{"explicit true", model.APIGWDigitalCredentials{Enable: &on}, true},
		{"explicit false", model.APIGWDigitalCredentials{Enable: &off}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := lookupClient(t, tc.dc)
			require.NoError(t, client.CreateCredentialOfferLookupMetadata(t.Context()))

			assert.Equal(t, tc.want, client.CredentialOfferLookupMetadata.DCAPIEnabled)
		})
	}
}
