package httpserver

import (
	"context"

	"github.com/sirosfoundation/siros-vc/internal/verifier/apiv1"

	"github.com/gin-gonic/gin"
)

// endpointRegisterClient handles OAuth 2.0 Dynamic Client Registration (RFC 7591)
//
//	@Summary		Register a client
//	@ID				verifier-register-client
//	@Description	Registers a relying party and returns its credentials, including the registration access token the RFC 7592 endpoints below require. Not served at all where dynamic registration is disabled, which is also when registration_endpoint is absent from discovery. The body is RFC 7591 client metadata: redirect_uris is required; grant_types defaults to ["authorization_code"] and response_types to ["code"], the only values accepted. Its schema is published as a free-form object - see the note in the Makefile's swagger-verifier target.
//	@Tags			client-registration
//	@Accept			json
//	@Produce		json
//	@Success		201		{object}	apiv1.ClientRegistrationResponse
//	@Failure		400				{object}	oauth2.OAuthError	"invalid_client_metadata or invalid_request"
//	@Failure		401				{object}	object				"The deployment requires an initial access token and none was accepted"
//	@Failure		404				{object}	nil					"Dynamic registration is disabled"
//	@Param			Authorization	header		string				false	"An INITIAL access token, required when dynamic_registration_auth is static or jwt. Not the registration access token, which this call returns for use on the operations below"
//	@Param			request			body		object				true	"RFC 7591 client metadata; see the description"
//	@Router			/register [post]
func (s *Service) endpointRegisterClient(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointRegisterClient called")

	// Parse request body
	var req apiv1.ClientRegistrationRequest
	if err := s.httpHelpers.Binding.Request(ctx, c, &req); err != nil {
		s.log.Debug("Failed to parse registration request", "err", err)
		return nil, apiv1.NewInvalidRequestError("Invalid client metadata in request body")
	}

	// Delegate to apiv1 layer
	response, err := s.apiv1.RegisterClient(ctx, &req)
	if err != nil {
		s.log.Debug("Client registration failed", "err", err)
		return nil, err
	}

	return response, nil
}

// endpointGetClientConfiguration handles retrieving client configuration (RFC 7592)
//
//	@Summary		Read a client registration
//	@ID				verifier-get-client
//	@Description	The current metadata of a registered client, for the holder of its registration access token.
//	@Tags			client-registration
//	@Produce		json
//	@Success		200				{object}	apiv1.ClientInformationResponse
//	@Failure		401				{object}	object	"Missing or wrong registration access token - and ALSO what an unknown client_id answers, because the token cannot match one that does not exist. The body is the framework's nested envelope, not a bare OAuth error object"
//	@Failure		404				{object}	nil		"Dynamic registration is disabled, so the route is not served"
//	@Param			client_id		path		string	true	"The client id returned at registration"
//	@Param			Authorization	header		string	true	"`Bearer <registration_access_token>`"
//	@Router			/register/{client_id} [get]
func (s *Service) endpointGetClientConfiguration(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointGetClientConfiguration called")

	request := &apiv1.GetClientInformationRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		return nil, apiv1.NewInvalidRequestError("Missing client_id parameter")
	}

	// Delegate to apiv1 layer
	response, err := s.apiv1.GetClientInformation(ctx, request)
	if err != nil {
		s.log.Debug("Get client configuration failed", "err", err)
		return nil, err
	}

	return response, nil
}

// endpointUpdateClient handles updating client configuration (RFC 7592)
//
//	@Summary		Update a client registration
//	@ID				verifier-update-client
//	@Description	Updates a registered client's metadata, in the same RFC 7591 shape POST /register takes. An omitted or empty member - client_name, scope, jwks_uri - leaves the stored value alone rather than clearing it, so this does not remove metadata by omission. Published as a free-form object for the reason POST /register gives.
//	@Tags			client-registration
//	@Accept			json
//	@Produce		json
//	@Success		200				{object}	apiv1.ClientRegistrationResponse
//	@Failure		400				{object}	oauth2.OAuthError	"invalid_client_metadata or invalid_request"
//	@Failure		401				{object}	object	"Missing or wrong registration access token, and what an unknown client_id answers too. The framework's nested envelope, not a bare OAuth error object"
//	@Failure		404				{object}	nil		"Dynamic registration is disabled, so the route is not served"
//	@Param			client_id		path		string	true	"The client id returned at registration"
//	@Param			Authorization	header		string	true	"`Bearer <registration_access_token>`"
//	@Param			request			body		object	true	"The members to change, in the same shape"
//	@Router			/register/{client_id} [put]
func (s *Service) endpointUpdateClient(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointUpdateClient called")

	request := &apiv1.UpdateClientRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		s.log.Debug("Failed to parse update request", "err", err)
		return nil, apiv1.NewInvalidRequestError("Invalid client metadata in request body")
	}

	// Delegate to apiv1 layer
	response, err := s.apiv1.UpdateClient(ctx, request)
	if err != nil {
		s.log.Debug("Client update failed", "err", err)
		return nil, err
	}

	return response, nil
}

// endpointDeleteClient handles deleting a client registration (RFC 7592)
//
//	@Summary		Delete a client registration
//	@ID				verifier-delete-client
//	@Description	Removes a registered client. Its credentials and registration access token stop working at once.
//	@Tags			client-registration
//	@Success		204				{object}	nil		"Deleted; no body"
//	@Failure		401				{object}	object	"Missing or wrong registration access token, and what an unknown client_id answers too. The framework's nested envelope, not a bare OAuth error object"
//	@Failure		404				{object}	nil		"Dynamic registration is disabled, so the route is not served"
//	@Param			client_id		path		string	true	"The client id returned at registration"
//	@Param			Authorization	header		string	true	"`Bearer <registration_access_token>`"
//	@Router			/register/{client_id} [delete]
func (s *Service) endpointDeleteClient(ctx context.Context, c *gin.Context) (any, error) {
	s.log.Debug("endpointDeleteClient called")

	request := &apiv1.DeleteClientRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		return nil, apiv1.NewInvalidRequestError("Missing client_id parameter")
	}

	// Delegate to apiv1 layer
	err := s.apiv1.DeleteClient(ctx, request)
	if err != nil {
		s.log.Debug("Client deletion failed", "err", err)
		return nil, err
	}

	return nil, nil
}
