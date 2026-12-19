package httpapi

import (
	"context"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListApplications(ctx context.Context, _ generated.ListApplicationsRequestObject) (generated.ListApplicationsResponseObject, error) {
	applications, err := s.visibleApplications(ctx)
	if err != nil {
		return nil, err
	}
	return generated.ListApplications200JSONResponse{
		Items: openAPIApplications(applications),
	}, nil
}

func (s *strictServer) CreateApplication(ctx context.Context, request generated.CreateApplicationRequestObject) (generated.CreateApplicationResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := control.Application{Name: request.Body.Name}
	if request.Body.Description != nil {
		input.Description = *request.Body.Description
	}
	application, err := s.server.store.CreateApplication(ctx, userFromContext(ctx).ID, input)
	if err != nil {
		return nil, err
	}
	return generated.CreateApplication201JSONResponse(openAPIApplication(application)), nil
}

func (s *strictServer) ExportApplications(ctx context.Context, _ generated.ExportApplicationsRequestObject) (generated.ExportApplicationsResponseObject, error) {
	applications, err := s.visibleApplications(ctx)
	if err != nil {
		return nil, err
	}
	return generated.ExportApplications200JSONResponse{
		Items: openAPIApplications(applications),
	}, nil
}

func (s *strictServer) DeleteApplication(ctx context.Context, request generated.DeleteApplicationRequestObject) (generated.DeleteApplicationResponseObject, error) {
	if err := s.server.store.DeleteApplication(ctx, userFromContext(ctx).ID, request.AppID); err != nil {
		return nil, err
	}
	return generated.DeleteApplication204Response{}, nil
}

func (s *strictServer) CreateEnvironment(ctx context.Context, request generated.CreateEnvironmentRequestObject) (generated.CreateEnvironmentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := control.Environment{Name: request.Body.Name}
	if request.Body.Kind != nil {
		input.Kind = *request.Body.Kind
	}
	environment, err := s.server.store.CreateEnvironment(ctx, userFromContext(ctx).ID, request.AppID, input)
	if err != nil {
		return nil, err
	}
	return generated.CreateEnvironment201JSONResponse(openAPIEnvironment(environment)), nil
}

func (s *strictServer) ListApplicationSettings(ctx context.Context, request generated.ListApplicationSettingsRequestObject) (generated.ListApplicationSettingsResponseObject, error) {
	settings, err := s.server.store.ListApplicationSettings(ctx, request.AppID, "")
	if err != nil {
		return nil, err
	}
	return generated.ListApplicationSettings200JSONResponse{Items: openAPIApplicationSettings(settings)}, nil
}

func (s *strictServer) UpdateApplicationSetting(ctx context.Context, request generated.UpdateApplicationSettingRequestObject) (generated.UpdateApplicationSettingResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	setting, err := s.server.store.UpsertApplicationSetting(ctx, userFromContext(ctx).ID, controlApplicationSettingFromOpenAPI(request.AppID, "", *request.Body))
	if err != nil {
		return nil, err
	}
	return generated.UpdateApplicationSetting200JSONResponse(openAPIApplicationSetting(setting)), nil
}

func (s *strictServer) DeleteApplicationSetting(ctx context.Context, request generated.DeleteApplicationSettingRequestObject) (generated.DeleteApplicationSettingResponseObject, error) {
	if err := s.server.store.DeleteApplicationSetting(ctx, userFromContext(ctx).ID, request.AppID, "", request.Key); err != nil {
		return nil, err
	}
	return generated.DeleteApplicationSetting204Response{}, nil
}

func (s *strictServer) ListEnvironmentSettings(ctx context.Context, request generated.ListEnvironmentSettingsRequestObject) (generated.ListEnvironmentSettingsResponseObject, error) {
	settings, err := s.server.store.ListApplicationSettings(ctx, request.AppID, request.EnvID)
	if err != nil {
		return nil, err
	}
	return generated.ListEnvironmentSettings200JSONResponse{Items: openAPIApplicationSettings(settings)}, nil
}

func (s *strictServer) UpdateEnvironmentSetting(ctx context.Context, request generated.UpdateEnvironmentSettingRequestObject) (generated.UpdateEnvironmentSettingResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	setting, err := s.server.store.UpsertApplicationSetting(ctx, userFromContext(ctx).ID, controlApplicationSettingFromOpenAPI(request.AppID, request.EnvID, *request.Body))
	if err != nil {
		return nil, err
	}
	return generated.UpdateEnvironmentSetting200JSONResponse(openAPIApplicationSetting(setting)), nil
}

func (s *strictServer) DeleteEnvironmentSetting(ctx context.Context, request generated.DeleteEnvironmentSettingRequestObject) (generated.DeleteEnvironmentSettingResponseObject, error) {
	if err := s.server.store.DeleteApplicationSetting(ctx, userFromContext(ctx).ID, request.AppID, request.EnvID, request.Key); err != nil {
		return nil, err
	}
	return generated.DeleteEnvironmentSetting204Response{}, nil
}

func (s *strictServer) RotateApplicationSecret(ctx context.Context, request generated.RotateApplicationSecretRequestObject) (generated.RotateApplicationSecretResponseObject, error) {
	application, err := s.server.store.RotateApplicationSecret(ctx, userFromContext(ctx).ID, request.AppID)
	if err != nil {
		return nil, err
	}
	return generated.RotateApplicationSecret200JSONResponse(openAPIApplication(application)), nil
}

func (s *strictServer) ListAgents(ctx context.Context, request generated.ListAgentsRequestObject) (generated.ListAgentsResponseObject, error) {
	agents, err := s.server.store.ListAgents(ctx, control.AgentQuery{Scope: entitlementScope(ctx),
		ApplicationID: stringFromPointer(request.Params.ApplicationId),
		EnvironmentID: stringFromPointer(request.Params.EnvironmentId),
	})
	if err != nil {
		return nil, err
	}
	return generated.ListAgents200JSONResponse{
		Items: openAPIAgents(agents),
	}, nil
}

func (s *strictServer) UpdateAgentAlias(ctx context.Context, request generated.UpdateAgentAliasRequestObject) (generated.UpdateAgentAliasResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	agent, err := s.server.store.UpdateAgentAlias(ctx, userFromContext(ctx).ID, request.AgentID, request.Body.Alias)
	if err != nil {
		return nil, err
	}
	return generated.UpdateAgentAlias200JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) SetAgentIgnored(ctx context.Context, request generated.SetAgentIgnoredRequestObject) (generated.SetAgentIgnoredResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	agent, err := s.server.store.SetAgentIgnored(ctx, userFromContext(ctx).ID, request.AgentID, request.Body.Ignored)
	if err != nil {
		return nil, err
	}
	return generated.SetAgentIgnored200JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) DeleteAgent(ctx context.Context, request generated.DeleteAgentRequestObject) (generated.DeleteAgentResponseObject, error) {
	report, err := s.server.store.DeleteAgents(ctx, userFromContext(ctx).ID, []string{request.AgentID})
	if err != nil {
		return nil, err
	}
	return generated.DeleteAgent200JSONResponse(openAPIAgentBatchOperationReport(report)), nil
}

func (s *strictServer) DeleteAgents(ctx context.Context, request generated.DeleteAgentsRequestObject) (generated.DeleteAgentsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.DeleteAgents(ctx, userFromContext(ctx).ID, request.Body.Ids)
	if err != nil {
		return nil, err
	}
	return generated.DeleteAgents200JSONResponse(openAPIAgentBatchOperationReport(report)), nil
}

func (s *strictServer) RegisterAgent(ctx context.Context, request generated.RegisterAgentRequestObject) (generated.RegisterAgentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := control.Agent{
		EnvironmentID: request.Body.EnvironmentId,
		Hostname:      request.Body.Hostname,
		Version:       request.Body.Version,
	}
	if request.Body.Runtime != nil {
		input.Runtime = *request.Body.Runtime
	}
	agent, err := s.server.store.RegisterAgent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input)
	if err != nil {
		return nil, err
	}
	return generated.RegisterAgent201JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) HeartbeatAgent(ctx context.Context, request generated.HeartbeatAgentRequestObject) (generated.HeartbeatAgentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	if err := s.authorizeAgent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, "", request.AgentID); err != nil {
		return nil, err
	}
	agent, err := s.server.store.HeartbeatAgent(ctx, request.AgentID, request.Body.Status, controlAgentRuntimeStateFromOpenAPI(request.Body.RuntimeState))
	if err != nil {
		return nil, err
	}
	return generated.HeartbeatAgent200JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) GetAgentPolicy(ctx context.Context, request generated.GetAgentPolicyRequestObject) (generated.GetAgentPolicyResponseObject, error) {
	started := time.Now()
	var policy control.PolicyVersion
	err := s.authorizeAgent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, "", request.AgentID)
	if err == nil {
		policy, err = s.server.store.GetAgentPolicy(ctx, request.AgentID)
	}
	s.server.metrics.observePolicyPull(time.Since(started), err)
	if err != nil {
		return nil, err
	}
	return generated.GetAgentPolicy200JSONResponse(openAPIPolicyVersion(policy)), nil
}

func openAPIApplications(applications []control.Application) []generated.Application {
	result := make([]generated.Application, 0, len(applications))
	for _, application := range applications {
		result = append(result, openAPIApplication(application))
	}
	return result
}

func openAPIApplication(application control.Application) generated.Application {
	var secret *string
	if application.Secret != "" {
		secret = &application.Secret
	}
	var policyID *string
	if application.PolicyID != "" {
		policyID = &application.PolicyID
	}
	var policyVersion *int
	if application.PolicyVersion != 0 {
		policyVersion = &application.PolicyVersion
	}
	environmentIDs := make([]string, 0, len(application.EnvironmentIDs))
	environmentIDs = append(environmentIDs, application.EnvironmentIDs...)
	return generated.Application{
		Id:             application.ID,
		Name:           application.Name,
		Description:    application.Description,
		Secret:         secret,
		CreatedAt:      application.CreatedAt,
		PolicyId:       policyID,
		PolicyVersion:  policyVersion,
		EnvironmentIds: environmentIDs,
	}
}

func openAPIEnvironment(environment control.Environment) generated.Environment {
	var policyID *string
	if environment.PolicyID != "" {
		policyID = &environment.PolicyID
	}
	var policyVersion *int
	if environment.PolicyVersion != 0 {
		policyVersion = &environment.PolicyVersion
	}
	return generated.Environment{
		Id:            environment.ID,
		ApplicationId: environment.ApplicationID,
		Name:          environment.Name,
		Kind:          environment.Kind,
		CreatedAt:     environment.CreatedAt,
		PolicyId:      policyID,
		PolicyVersion: policyVersion,
	}
}

func openAPIAgents(agents []control.Agent) []generated.Agent {
	result := make([]generated.Agent, 0, len(agents))
	for _, agent := range agents {
		result = append(result, openAPIAgent(agent))
	}
	return result
}

func openAPIAgent(agent control.Agent) generated.Agent {
	var policyID *string
	if agent.PolicyID != "" {
		policyID = &agent.PolicyID
	}
	var policyVersion *int
	if agent.PolicyVersion != 0 {
		policyVersion = &agent.PolicyVersion
	}
	var alias *string
	if agent.Alias != "" {
		alias = &agent.Alias
	}
	var ignoredAt *time.Time
	if !agent.IgnoredAt.IsZero() {
		ignoredAt = &agent.IgnoredAt
	}
	return generated.Agent{
		Id:            agent.ID,
		ApplicationId: agent.ApplicationID,
		EnvironmentId: agent.EnvironmentID,
		Hostname:      agent.Hostname,
		Alias:         alias,
		Runtime:       agent.Runtime,
		Version:       agent.Version,
		Status:        agent.Status,
		LastSeenAt:    agent.LastSeenAt,
		PolicyId:      policyID,
		PolicyVersion: policyVersion,
		IgnoredAt:     ignoredAt,
		RuntimeState:  openAPIAgentRuntimeState(agent.RuntimeState),
	}
}

func controlAgentRuntimeStateFromOpenAPI(input *generated.AgentRuntimeState) *control.AgentRuntimeState {
	if input == nil {
		return nil
	}
	state := &control.AgentRuntimeState{
		Mode:              stringFromPointer(input.Mode),
		OutsideRequest:    stringFromPointer(input.OutsideRequest),
		InstalledPolicyID: stringFromPointer(input.InstalledPolicyId),
		AgentLine:         stringFromPointer(input.AgentLine),
		JavaVersion:       stringFromPointer(input.JavaVersion),
		DaemonVersion:     stringFromPointer(input.DaemonVersion),
	}
	if input.InstalledPolicyVersion != nil {
		state.InstalledPolicyVersion = *input.InstalledPolicyVersion
	}
	if input.ControlWriteRefused != nil {
		v := *input.ControlWriteRefused
		state.ControlWriteRefused = &v
	}
	if input.HookMissesCount != nil {
		v := *input.HookMissesCount
		state.HookMissesCount = &v
	}
	if input.HookMissesSuppressed != nil {
		v := *input.HookMissesSuppressed
		state.HookMissesSuppressed = &v
	}
	return state
}

func openAPIAgentRuntimeState(state *control.AgentRuntimeState) *generated.AgentRuntimeState {
	if state == nil {
		return nil
	}
	out := &generated.AgentRuntimeState{
		ControlWriteRefused:  state.ControlWriteRefused,
		HookMissesCount:      state.HookMissesCount,
		HookMissesSuppressed: state.HookMissesSuppressed,
	}
	if state.Mode != "" {
		v := state.Mode
		out.Mode = &v
	}
	if state.OutsideRequest != "" {
		v := state.OutsideRequest
		out.OutsideRequest = &v
	}
	if state.InstalledPolicyID != "" {
		v := state.InstalledPolicyID
		out.InstalledPolicyId = &v
	}
	if state.InstalledPolicyVersion != 0 {
		v := state.InstalledPolicyVersion
		out.InstalledPolicyVersion = &v
	}
	if state.AgentLine != "" {
		v := state.AgentLine
		out.AgentLine = &v
	}
	if state.JavaVersion != "" {
		v := state.JavaVersion
		out.JavaVersion = &v
	}
	if state.DaemonVersion != "" {
		v := state.DaemonVersion
		out.DaemonVersion = &v
	}
	return out
}

func openAPIAgentBatchOperationReport(report control.AgentBatchOperationReport) generated.AgentBatchOperationReport {
	return generated.AgentBatchOperationReport{
		Ids:   report.IDs,
		Count: report.Count,
	}
}

func openAPIApplicationSettings(settings []control.ApplicationSetting) []generated.ApplicationSetting {
	result := make([]generated.ApplicationSetting, 0, len(settings))
	for _, setting := range settings {
		result = append(result, openAPIApplicationSetting(setting))
	}
	return result
}

func openAPIApplicationSetting(setting control.ApplicationSetting) generated.ApplicationSetting {
	var environmentID *string
	if setting.EnvironmentID != "" {
		environmentID = &setting.EnvironmentID
	}
	var updatedBy *string
	if setting.UpdatedBy != "" {
		updatedBy = &setting.UpdatedBy
	}
	var inherited *[]string
	if len(setting.Inherited) > 0 {
		names := append([]string(nil), setting.Inherited...)
		inherited = &names
	}
	value := copyStringAnyMap(setting.Value)
	if setting.Key == control.SettingKeyDecisionModel {
		value = control.MaskDecisionModelSetting(value)
	}
	return generated.ApplicationSetting{
		ApplicationId: setting.ApplicationID,
		EnvironmentId: environmentID,
		Key:           setting.Key,
		Value:         value,
		Inherited:     inherited,
		UpdatedBy:     updatedBy,
		UpdatedAt:     setting.UpdatedAt,
	}
}

func controlApplicationSettingFromOpenAPI(appID string, environmentID string, input generated.ApplicationSettingUpdate) control.ApplicationSetting {
	return control.ApplicationSetting{
		ApplicationID: appID,
		EnvironmentID: environmentID,
		Key:           input.Key,
		Value:         copyStringAnyMap(input.Value),
	}
}

func openAPIApplicationConfig(config control.ApplicationConfig) generated.ApplicationConfig {
	var decisionModel *map[string]any
	if config.DecisionModel != nil {
		dm := control.MaskDecisionModelSetting(config.DecisionModel)
		decisionModel = &dm
	}
	return generated.ApplicationConfig{
		Allowlist:                     copyStringAnyMap(config.Allowlist),
		Hardening:                     copyStringAnyMap(config.Hardening),
		DecisionModel:                 decisionModel,
		AlertDelivery:                 copyStringAnyMap(config.AlertDelivery),
		DependencyVulnerabilityPolicy: copyStringAnyMap(config.DependencyVulnerabilityPolicy),
	}
}
