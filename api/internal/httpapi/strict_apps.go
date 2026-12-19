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

func (s *strictServer) ListAgents(ctx context.Context, request generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	query, err := controlAgentQuery(ctx, request.Params)
	if err != nil {
		return nil, err
	}
	page, err := s.server.store.ListAgents(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]generated.Agent, len(page.Items))
	for i, view := range page.Items {
		items[i] = openAPIAgent(view)
	}
	return generated.ListAgents200JSONResponse{Items: items, Total: page.Total}, nil
}

func (s *strictServer) GetAgent(ctx context.Context, request generated.GetAgentRequestObject) (generated.GetAgentResponseObject, error) {
	view, err := s.server.store.GetAgent(ctx, request.AgentID)
	if err != nil {
		return nil, err
	}
	return generated.GetAgent200JSONResponse(openAPIAgent(view)), nil
}

func (s *strictServer) UpdateAgent(ctx context.Context, request generated.UpdateAgentRequestObject) (generated.UpdateAgentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	patch, err := controlAgentPatch(*request.Body)
	if err != nil {
		return nil, err
	}
	view, err := s.server.store.UpdateAgent(ctx, userFromContext(ctx).ID, request.AgentID, patch)
	if err != nil {
		return nil, err
	}
	return generated.UpdateAgent200JSONResponse(openAPIAgent(view)), nil
}

func (s *strictServer) DeleteAgent(ctx context.Context, request generated.DeleteAgentRequestObject) (generated.DeleteAgentResponseObject, error) {
	report, err := s.server.store.DeleteAgents(ctx, userFromContext(ctx).ID, []string{request.AgentID})
	if err != nil {
		return nil, err
	}
	if len(report.IDs) == 0 {
		return nil, control.ErrNotFound
	}
	return generated.DeleteAgent204Response{}, nil
}

func (s *strictServer) DeleteAgents(ctx context.Context, request generated.DeleteAgentsRequestObject) (generated.DeleteAgentsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	if err := checkIDList(request.Body.Ids); err != nil {
		return nil, err
	}
	report, err := s.server.store.DeleteAgents(ctx, userFromContext(ctx).ID, request.Body.Ids)
	if err != nil {
		return nil, err
	}
	return generated.DeleteAgents200JSONResponse{Ids: append([]string{}, report.IDs...)}, nil
}
