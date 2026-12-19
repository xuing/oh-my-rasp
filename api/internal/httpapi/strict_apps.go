package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *strictServer) ListApplications(ctx context.Context, _ generated.ListApplicationsRequestObject) (generated.ListApplicationsResponseObject, error) {
	apps, err := s.server.store.ListApplications(ctx, tenancy.FromContext(ctx))
	if err != nil {
		return nil, err
	}
	items := make([]generated.Application, 0, len(apps))
	for _, app := range apps {
		items = append(items, openAPIApplication(app))
	}
	return generated.ListApplications200JSONResponse{Items: items}, nil
}

func (s *strictServer) CreateApplication(ctx context.Context, request generated.CreateApplicationRequestObject) (generated.CreateApplicationResponseObject, error) {
	if request.Body == nil {
		return nil, control.InvalidField("", control.FieldRequired, "is required")
	}
	body := request.Body
	input := control.Application{Name: body.Name, Description: stringFromPointer(body.Description)}
	if body.Environments == nil {
		input.Environments = []control.Environment{{Name: control.EnvironmentKindProduction, Kind: control.EnvironmentKindProduction}}
	} else {
		for _, env := range *body.Environments {
			input.Environments = append(input.Environments, control.Environment{Name: env.Name, Kind: string(env.Kind)})
		}
	}
	if err := control.ValidateApplicationCreate(input.Name, input.Description, input.Environments); err != nil {
		return nil, err
	}
	created, err := s.server.store.CreateApplication(ctx, userFromContext(ctx).ID, input)
	if err != nil {
		return nil, err
	}
	return generated.CreateApplication201JSONResponse{Application: openAPIApplication(created), Secret: created.Secret}, nil
}

func (s *strictServer) GetApplication(ctx context.Context, request generated.GetApplicationRequestObject) (generated.GetApplicationResponseObject, error) {
	app, err := s.server.store.GetApplication(ctx, request.AppID)
	if err != nil {
		return nil, err
	}
	return generated.GetApplication200JSONResponse(openAPIApplication(app)), nil
}

func (s *strictServer) UpdateApplication(ctx context.Context, request generated.UpdateApplicationRequestObject) (generated.UpdateApplicationResponseObject, error) {
	if request.Body == nil {
		return nil, control.InvalidField("", control.FieldRequired, "is required")
	}
	patch := control.ApplicationPatch{Name: request.Body.Name, Description: request.Body.Description}
	if err := control.ValidateApplicationPatch(patch); err != nil {
		return nil, err
	}
	app, err := s.server.store.UpdateApplication(ctx, userFromContext(ctx).ID, request.AppID, patch)
	if err != nil {
		return nil, err
	}
	return generated.UpdateApplication200JSONResponse(openAPIApplication(app)), nil
}

func (s *strictServer) DeleteApplication(ctx context.Context, request generated.DeleteApplicationRequestObject) (generated.DeleteApplicationResponseObject, error) {
	if err := s.server.store.DeleteApplication(ctx, userFromContext(ctx).ID, request.AppID); err != nil {
		return nil, err
	}
	return generated.DeleteApplication204Response{}, nil
}

func (s *strictServer) RotateApplicationSecret(ctx context.Context, request generated.RotateApplicationSecretRequestObject) (generated.RotateApplicationSecretResponseObject, error) {
	if request.Body == nil {
		return nil, control.InvalidField("", control.FieldRequired, "is required")
	}
	if request.Body.ExpectedSecretVersion < 1 {
		return nil, control.InvalidField("/expected_secret_version", control.FieldOutOfRange, "must be at least 1")
	}
	rotated, err := s.server.store.RotateApplicationSecret(ctx, userFromContext(ctx).ID, request.AppID, request.Body.ExpectedSecretVersion)
	if err != nil {
		return nil, err
	}
	return generated.RotateApplicationSecret200JSONResponse{Secret: rotated.Secret, SecretPreview: rotated.Preview, SecretVersion: rotated.Version}, nil
}

func (s *strictServer) CreateEnvironment(ctx context.Context, request generated.CreateEnvironmentRequestObject) (generated.CreateEnvironmentResponseObject, error) {
	if request.Body == nil {
		return nil, control.InvalidField("", control.FieldRequired, "is required")
	}
	input := control.Environment{Name: request.Body.Name, Kind: string(request.Body.Kind)}
	if err := control.ValidateEnvironmentCreate(input); err != nil {
		return nil, err
	}
	env, err := s.server.store.CreateEnvironment(ctx, userFromContext(ctx).ID, request.AppID, input)
	if err != nil {
		return nil, err
	}
	return generated.CreateEnvironment201JSONResponse(openAPIEnvironment(env)), nil
}

func (s *strictServer) UpdateEnvironment(ctx context.Context, request generated.UpdateEnvironmentRequestObject) (generated.UpdateEnvironmentResponseObject, error) {
	if request.Body == nil {
		return nil, control.InvalidField("", control.FieldRequired, "is required")
	}
	patch := control.EnvironmentPatch{Name: request.Body.Name}
	if request.Body.Kind != nil {
		kind := string(*request.Body.Kind)
		patch.Kind = &kind
	}
	if err := control.ValidateEnvironmentPatch(patch); err != nil {
		return nil, err
	}
	env, err := s.server.store.UpdateEnvironment(ctx, userFromContext(ctx).ID, request.AppID, request.EnvID, patch)
	if err != nil {
		return nil, err
	}
	return generated.UpdateEnvironment200JSONResponse(openAPIEnvironment(env)), nil
}

func (s *strictServer) DeleteEnvironment(ctx context.Context, request generated.DeleteEnvironmentRequestObject) (generated.DeleteEnvironmentResponseObject, error) {
	if err := s.server.store.DeleteEnvironment(ctx, userFromContext(ctx).ID, request.AppID, request.EnvID); err != nil {
		return nil, err
	}
	return generated.DeleteEnvironment204Response{}, nil
}

func openAPIApplication(app control.Application) generated.Application {
	environments := make([]generated.Environment, 0, len(app.Environments))
	for _, env := range app.Environments {
		environments = append(environments, openAPIEnvironment(env))
	}
	view := generated.Application{
		Id:            app.ID,
		Name:          app.Name,
		Description:   app.Description,
		SecretVersion: app.SecretVersion,
		CreatedAt:     app.CreatedAt,
		Environments:  environments,
		Fleet:         generated.FleetCounts{Total: app.Fleet.Total, Online: app.Fleet.Online},
	}
	if app.SecretPreview != "" {
		view.SecretPreview = &app.SecretPreview
	}
	return view
}

func openAPIEnvironment(env control.Environment) generated.Environment {
	return generated.Environment{
		Id:            env.ID,
		ApplicationId: env.ApplicationID,
		Name:          env.Name,
		Kind:          generated.EnvironmentKind(control.NormalizeEnvironmentKind(env.Kind)),
		CreatedAt:     env.CreatedAt,
	}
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
