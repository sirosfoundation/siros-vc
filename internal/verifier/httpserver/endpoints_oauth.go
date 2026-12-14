package httpserver

import (
	"context"

	"github.com/sirosfoundation/siros-vc/pkg/openid4vci"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
)

// endpointOAuthPar is registered but does not yet push anything: it binds
// the request and answers 201 with no body, because the call into apiv1 is
// still commented out. Documented as it behaves, so an integrator is not
// told it works. The discovery metadata does not advertise it.
//
//	@Summary		Pushed authorization request (not implemented)
//	@ID				verifier-par
//	@Description	Accepts and discards a pushed authorization request. It answers 201 with an empty body and no request_uri, so it cannot yet be used to start an authorization. Use the query parameters on /authorize instead.
//	@Tags			oauth2
//	@Accept			x-www-form-urlencoded
//	@Produce		json
//	@Success		201	{object}	nil	"Empty body; no request_uri is issued"
//	@Router			/op/par [post]
func (s *Service) endpointOAuthPar(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointAuthPar")
	defer span.End()

	s.log.Debug("endpointOAuthPar")
	request := &openid4vci.PARRequest{}
	if err := s.httpHelpers.Binding.Request(ctx, c, request); err != nil {
		span.SetStatus(codes.Error, err.Error())
		s.log.Error(err, "binding error")
		return nil, err
	}

	//reply, err := s.apiv1.OAuthPar(ctx, request)
	//if err != nil {
	//	span.SetStatus(codes.Error, err.Error())
	//	s.log.Error(err, "par error")
	//	if errors.Is(err, oauth2.ErrInvalidClient) {
	//		c.AbortWithStatus(http.StatusMethodNotAllowed)
	//		return nil, nil
	//	}
	//	return nil, err
	//}
	//s.log.Debug("par", "reply", reply)

	return nil, nil
}

// endpointOAuthMetadata serves the authorization server metadata.
//
//	@Summary		OAuth 2.0 authorization server metadata
//	@ID				verifier-oauth-metadata
//	@Description	The RFC 8414 metadata for this verifier acting as an authorization server. registration_endpoint is present only where dynamic client registration is enabled.
//	@Tags			discovery
//	@Produce		json
//	@Success		200	{object}	oauth2.AuthorizationServerMetadata
//	@Router			/.well-known/oauth-authorization-server [get]
func (s *Service) endpointOAuthMetadata(ctx context.Context, c *gin.Context) (any, error) {
	ctx, span := s.tracer.Start(ctx, "httpserver:endpointMetadata")
	defer span.End()

	reply, err := s.apiv1.OAuthMetadata(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}

	c.SetAccepted("application/json")
	return reply, nil
}
