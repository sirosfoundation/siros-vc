package httpserver

import (
	"context"

	"github.com/sirosfoundation/siros-vc/internal/gen/status/apiv1_status"

	"github.com/gin-gonic/gin"
)

// endpointHealth reports whether the verifier and its dependencies are up.
//
//	@Summary		Health
//	@ID				verifier-health
//	@Description	Liveness and readiness of the verifier and each dependency it needs to answer a request.
//	@Tags			ops
//	@Produce		json
//	@Success		200	{object}	map[string]interface{}	"The status of the verifier and of each dependency"
//	@Router			/health [get]
func (s *Service) endpointHealth(ctx context.Context, c *gin.Context) (any, error) {
	request := &apiv1_status.StatusRequest{}
	reply, err := s.apiv1.Health(ctx, request)
	if err != nil {
		return nil, err
	}
	return reply, nil
}
