package httpapi

import (
	"context"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetApiV1Applications(ctx context.Context, _ generated.GetApiV1ApplicationsRequestObject) (generated.GetApiV1ApplicationsResponseObject, error) {
	// TODO(tenant-isolation): scope this listing to the caller's tenant/application
	// grants instead of returning every application. Tracked as finding
	// no-application-tenant-isolation (deferred to a dedicated PR).
	applications, err := s.server.store.ListApplications(ctx)
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1Applications200JSONResponse{
		Items: openAPIApplications(applications),
	}, nil
}

func (s *strictServer) PostApiV1Applications(ctx context.Context, request generated.PostApiV1ApplicationsRequestObject) (generated.PostApiV1ApplicationsResponseObject, error) {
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
	return generated.PostApiV1Applications201JSONResponse(openAPIApplication(application)), nil
}

func (s *strictServer) GetApiV1ApplicationsExport(ctx context.Context, _ generated.GetApiV1ApplicationsExportRequestObject) (generated.GetApiV1ApplicationsExportResponseObject, error) {
	applications, err := s.server.store.ListApplications(ctx)
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1ApplicationsExport200JSONResponse{
		Items: openAPIApplications(applications),
	}, nil
}

func (s *strictServer) DeleteApiV1ApplicationsAppID(ctx context.Context, request generated.DeleteApiV1ApplicationsAppIDRequestObject) (generated.DeleteApiV1ApplicationsAppIDResponseObject, error) {
	if err := s.server.store.DeleteApplication(ctx, userFromContext(ctx).ID, request.AppID); err != nil {
		return nil, err
	}
	return generated.DeleteApiV1ApplicationsAppID204Response{}, nil
}

func (s *strictServer) PostApiV1ApplicationsAppIDEnvironments(ctx context.Context, request generated.PostApiV1ApplicationsAppIDEnvironmentsRequestObject) (generated.PostApiV1ApplicationsAppIDEnvironmentsResponseObject, error) {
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
	return generated.PostApiV1ApplicationsAppIDEnvironments201JSONResponse(openAPIEnvironment(environment)), nil
}

func (s *strictServer) GetApiV1ApplicationsAppIDSettings(ctx context.Context, request generated.GetApiV1ApplicationsAppIDSettingsRequestObject) (generated.GetApiV1ApplicationsAppIDSettingsResponseObject, error) {
	settings, err := s.server.store.ListApplicationSettings(ctx, request.AppID, "")
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1ApplicationsAppIDSettings200JSONResponse{Items: openAPIApplicationSettings(settings)}, nil
}

func (s *strictServer) PutApiV1ApplicationsAppIDSettings(ctx context.Context, request generated.PutApiV1ApplicationsAppIDSettingsRequestObject) (generated.PutApiV1ApplicationsAppIDSettingsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	setting, err := s.server.store.UpsertApplicationSetting(ctx, userFromContext(ctx).ID, controlApplicationSettingFromOpenAPI(request.AppID, "", *request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PutApiV1ApplicationsAppIDSettings200JSONResponse(openAPIApplicationSetting(setting)), nil
}

func (s *strictServer) DeleteApiV1ApplicationsAppIDSettingsKey(ctx context.Context, request generated.DeleteApiV1ApplicationsAppIDSettingsKeyRequestObject) (generated.DeleteApiV1ApplicationsAppIDSettingsKeyResponseObject, error) {
	if err := s.server.store.DeleteApplicationSetting(ctx, userFromContext(ctx).ID, request.AppID, "", request.Key); err != nil {
		return nil, err
	}
	return generated.DeleteApiV1ApplicationsAppIDSettingsKey204Response{}, nil
}

func (s *strictServer) GetApiV1ApplicationsAppIDEnvironmentsEnvIDSettings(ctx context.Context, request generated.GetApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsRequestObject) (generated.GetApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsResponseObject, error) {
	settings, err := s.server.store.ListApplicationSettings(ctx, request.AppID, request.EnvID)
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1ApplicationsAppIDEnvironmentsEnvIDSettings200JSONResponse{Items: openAPIApplicationSettings(settings)}, nil
}

func (s *strictServer) PutApiV1ApplicationsAppIDEnvironmentsEnvIDSettings(ctx context.Context, request generated.PutApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsRequestObject) (generated.PutApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	setting, err := s.server.store.UpsertApplicationSetting(ctx, userFromContext(ctx).ID, controlApplicationSettingFromOpenAPI(request.AppID, request.EnvID, *request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PutApiV1ApplicationsAppIDEnvironmentsEnvIDSettings200JSONResponse(openAPIApplicationSetting(setting)), nil
}

func (s *strictServer) DeleteApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsKey(ctx context.Context, request generated.DeleteApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsKeyRequestObject) (generated.DeleteApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsKeyResponseObject, error) {
	if err := s.server.store.DeleteApplicationSetting(ctx, userFromContext(ctx).ID, request.AppID, request.EnvID, request.Key); err != nil {
		return nil, err
	}
	return generated.DeleteApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsKey204Response{}, nil
}

func (s *strictServer) PostApiV1ApplicationsAppIDSecretRotate(ctx context.Context, request generated.PostApiV1ApplicationsAppIDSecretRotateRequestObject) (generated.PostApiV1ApplicationsAppIDSecretRotateResponseObject, error) {
	application, err := s.server.store.RotateApplicationSecret(ctx, userFromContext(ctx).ID, request.AppID)
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1ApplicationsAppIDSecretRotate200JSONResponse(openAPIApplication(application)), nil
}

func (s *strictServer) GetApiV1Agents(ctx context.Context, request generated.GetApiV1AgentsRequestObject) (generated.GetApiV1AgentsResponseObject, error) {
	// TODO(tenant-isolation): restrict to applications the caller is entitled to;
	// the application_id filter here is caller-supplied, not enforced. Tracked as
	// finding no-application-tenant-isolation (deferred to a dedicated PR).
	agents, err := s.server.store.ListAgents(ctx, control.AgentQuery{
		ApplicationID: stringFromPointer(request.Params.ApplicationId),
		EnvironmentID: stringFromPointer(request.Params.EnvironmentId),
	})
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1Agents200JSONResponse{
		Items: openAPIAgents(agents),
	}, nil
}

func (s *strictServer) PutApiV1AgentsAgentIDAlias(ctx context.Context, request generated.PutApiV1AgentsAgentIDAliasRequestObject) (generated.PutApiV1AgentsAgentIDAliasResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	agent, err := s.server.store.UpdateAgentAlias(ctx, userFromContext(ctx).ID, request.AgentID, request.Body.Alias)
	if err != nil {
		return nil, err
	}
	return generated.PutApiV1AgentsAgentIDAlias200JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) PostApiV1AgentsAgentIDIgnore(ctx context.Context, request generated.PostApiV1AgentsAgentIDIgnoreRequestObject) (generated.PostApiV1AgentsAgentIDIgnoreResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	agent, err := s.server.store.SetAgentIgnored(ctx, userFromContext(ctx).ID, request.AgentID, request.Body.Ignored)
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1AgentsAgentIDIgnore200JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) DeleteApiV1AgentsAgentID(ctx context.Context, request generated.DeleteApiV1AgentsAgentIDRequestObject) (generated.DeleteApiV1AgentsAgentIDResponseObject, error) {
	report, err := s.server.store.DeleteAgents(ctx, userFromContext(ctx).ID, []string{request.AgentID})
	if err != nil {
		return nil, err
	}
	return generated.DeleteApiV1AgentsAgentID200JSONResponse(openAPIAgentBatchOperationReport(report)), nil
}

func (s *strictServer) PostApiV1AgentsBatchDelete(ctx context.Context, request generated.PostApiV1AgentsBatchDeleteRequestObject) (generated.PostApiV1AgentsBatchDeleteResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.DeleteAgents(ctx, userFromContext(ctx).ID, request.Body.Ids)
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1AgentsBatchDelete200JSONResponse(openAPIAgentBatchOperationReport(report)), nil
}

func (s *strictServer) PostApiV1AgentsRegister(ctx context.Context, request generated.PostApiV1AgentsRegisterRequestObject) (generated.PostApiV1AgentsRegisterResponseObject, error) {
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
	return generated.PostApiV1AgentsRegister201JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) PostApiV1AgentsAgentIDHeartbeat(ctx context.Context, request generated.PostApiV1AgentsAgentIDHeartbeatRequestObject) (generated.PostApiV1AgentsAgentIDHeartbeatResponseObject, error) {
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
	return generated.PostApiV1AgentsAgentIDHeartbeat200JSONResponse(openAPIAgent(agent)), nil
}

func (s *strictServer) GetApiV1AgentsAgentIDPolicy(ctx context.Context, request generated.GetApiV1AgentsAgentIDPolicyRequestObject) (generated.GetApiV1AgentsAgentIDPolicyResponseObject, error) {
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
	return generated.GetApiV1AgentsAgentIDPolicy200JSONResponse(openAPIPolicyVersion(policy)), nil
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
