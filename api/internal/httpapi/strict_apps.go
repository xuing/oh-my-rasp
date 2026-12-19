package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListApplications(context.Context, generated.ListApplicationsRequestObject) (generated.ListApplicationsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CreateApplication(context.Context, generated.CreateApplicationRequestObject) (generated.CreateApplicationResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetApplication(context.Context, generated.GetApplicationRequestObject) (generated.GetApplicationResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateApplication(context.Context, generated.UpdateApplicationRequestObject) (generated.UpdateApplicationResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) DeleteApplication(ctx context.Context, request generated.DeleteApplicationRequestObject) (generated.DeleteApplicationResponseObject, error) {
	if err := s.server.store.DeleteApplication(ctx, userFromContext(ctx).ID, request.AppID); err != nil {
		return nil, err
	}
	return generated.DeleteApplication204Response{}, nil
}

func (s *strictServer) RotateApplicationSecret(context.Context, generated.RotateApplicationSecretRequestObject) (generated.RotateApplicationSecretResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CreateEnvironment(context.Context, generated.CreateEnvironmentRequestObject) (generated.CreateEnvironmentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateEnvironment(context.Context, generated.UpdateEnvironmentRequestObject) (generated.UpdateEnvironmentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) DeleteEnvironment(context.Context, generated.DeleteEnvironmentRequestObject) (generated.DeleteEnvironmentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListAgents(context.Context, generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetAgent(context.Context, generated.GetAgentRequestObject) (generated.GetAgentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateAgent(context.Context, generated.UpdateAgentRequestObject) (generated.UpdateAgentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) DeleteAgent(context.Context, generated.DeleteAgentRequestObject) (generated.DeleteAgentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) DeleteAgents(context.Context, generated.DeleteAgentsRequestObject) (generated.DeleteAgentsResponseObject, error) {
	return nil, control.ErrNotImplemented
}
