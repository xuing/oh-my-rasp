package httpapi

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetApplicationSettings(ctx context.Context, request generated.GetApplicationSettingsRequestObject) (generated.GetApplicationSettingsResponseObject, error) {
	settings, err := s.server.store.ScopeSettings(ctx, control.SettingsScope{ApplicationID: request.AppID})
	if err != nil {
		return nil, err
	}
	return generated.GetApplicationSettings200JSONResponse(openAPIScopeSettings(settings)), nil
}

func (s *strictServer) UpdateApplicationSettings(ctx context.Context, request generated.UpdateApplicationSettingsRequestObject) (generated.UpdateApplicationSettingsResponseObject, error) {
	scope := control.SettingsScope{ApplicationID: request.AppID}
	settings, err := s.server.store.UpdateScopeSettings(ctx, scope, settingsPatchFromOpenAPI(request.Body))
	if err != nil {
		return nil, err
	}
	return generated.UpdateApplicationSettings200JSONResponse(openAPIScopeSettings(settings)), nil
}

func (s *strictServer) GetEnvironmentSettings(ctx context.Context, request generated.GetEnvironmentSettingsRequestObject) (generated.GetEnvironmentSettingsResponseObject, error) {
	settings, err := s.server.store.ScopeSettings(ctx, control.SettingsScope{ApplicationID: request.AppID, EnvironmentID: request.EnvID})
	if err != nil {
		return nil, err
	}
	return generated.GetEnvironmentSettings200JSONResponse(openAPIScopeSettings(settings)), nil
}

func (s *strictServer) UpdateEnvironmentSettings(ctx context.Context, request generated.UpdateEnvironmentSettingsRequestObject) (generated.UpdateEnvironmentSettingsResponseObject, error) {
	scope := control.SettingsScope{ApplicationID: request.AppID, EnvironmentID: request.EnvID}
	settings, err := s.server.store.UpdateScopeSettings(ctx, scope, settingsPatchFromOpenAPI(request.Body))
	if err != nil {
		return nil, err
	}
	return generated.UpdateEnvironmentSettings200JSONResponse(openAPIScopeSettings(settings)), nil
}

func settingsPatchFromOpenAPI(body *generated.ScopeSettingsPatch) control.SettingsPatch {
	if body == nil {
		return control.SettingsPatch{}
	}
	patch := control.SettingsPatch{ExpectedRevision: body.ExpectedRevision}
	if h := body.Hardening; h != nil {
		patch.Hardening = &control.HardeningFields{
			Mode:                  (*string)(h.Mode),
			BlockReflectionAbuse:  h.BlockReflectionAbuse,
			BlockProcessExecution: h.BlockProcessExecution,
			OutsideRequest:        (*string)(h.OutsideRequest),
		}
	}
	if a := body.Allowlist; a != nil {
		patch.Allowlist = &control.AllowlistFields{Enabled: a.Enabled, Entries: a.Entries}
	}
	if m := body.DecisionModel; m != nil {
		patch.DecisionModel = &control.DecisionModelInput{DecisionModel: control.DecisionModel{
			Enabled:           m.Enabled,
			Provider:          string(m.Provider),
			Endpoint:          m.Endpoint,
			Model:             m.Model,
			BlockThreshold:    m.BlockThreshold,
			LogThreshold:      m.LogThreshold,
			TimeoutMs:         m.TimeoutMs,
			FailMode:          string(m.FailMode),
			TriggerMode:       string(m.TriggerMode),
			RequireSuspicious: m.RequireSuspicious,
			EnabledHooks:      m.EnabledHooks,
			URIAllowlist:      m.UriAllowlist,
			URIExcludelist:    m.UriExcludelist,
		}}
		if m.ApiKey != nil {
			patch.DecisionModel.APIKey = *m.ApiKey
		}
	}
	if body.Clear != nil {
		for _, field := range *body.Clear {
			patch.Clear = append(patch.Clear, string(field))
		}
	}
	return patch
}

func openAPIScopeSettings(settings control.ScopeSettings) generated.ScopeSettings {
	var out generated.ScopeSettings
	out.ApplicationId = settings.Scope.ApplicationID
	if id := settings.Scope.EnvironmentID; id != "" {
		out.EnvironmentId = &id
	}
	effective, own, sources := settings.Effective, settings.Own, settings.Sources
	out.Hardening.Effective, out.Hardening.Inherited = openAPIHardening(effective.Hardening), openAPIHardening(settings.Inherited.Hardening)
	out.Hardening.Own = generated.HardeningFields{
		Mode:                  (*generated.HardeningMode)(own.Hardening.Mode),
		BlockReflectionAbuse:  own.Hardening.BlockReflectionAbuse,
		BlockProcessExecution: own.Hardening.BlockProcessExecution,
		OutsideRequest:        (*generated.OutsideRequestAction)(own.Hardening.OutsideRequest),
	}
	out.Hardening.Sources = generated.HardeningSources{
		Mode:                  generated.SettingSource(sources.Mode),
		BlockReflectionAbuse:  generated.SettingSource(sources.BlockReflectionAbuse),
		BlockProcessExecution: generated.SettingSource(sources.BlockProcessExecution),
		OutsideRequest:        generated.SettingSource(sources.OutsideRequest),
	}
	out.Allowlist.Effective, out.Allowlist.Inherited = generated.Allowlist(effective.Allowlist), generated.Allowlist(settings.Inherited.Allowlist)
	out.Allowlist.Own = generated.AllowlistOwn{Enabled: own.Allowlist.Enabled, Entries: own.Allowlist.Entries}
	out.Allowlist.Sources = generated.AllowlistSources{
		Enabled: generated.SettingSource(sources.AllowlistEnabled),
		Entries: generated.SettingSource(sources.AllowlistEntries),
	}
	model := effective.DecisionModel
	out.DecisionModel = generated.DecisionModelSetting{
		Configured: sources.DecisionModel != control.SourceDefault,
		Source:     generated.SettingSource(sources.DecisionModel),
		Value: generated.DecisionModel{
			Enabled:           model.Enabled,
			Provider:          model.Provider,
			Endpoint:          model.Endpoint,
			Model:             model.Model,
			BlockThreshold:    model.BlockThreshold,
			LogThreshold:      model.LogThreshold,
			TimeoutMs:         model.TimeoutMs,
			FailMode:          model.FailMode,
			TriggerMode:       model.TriggerMode,
			RequireSuspicious: model.RequireSuspicious,
			EnabledHooks:      model.EnabledHooks,
			UriAllowlist:      model.URIAllowlist,
			UriExcludelist:    model.URIExcludelist,
		},
		AllowedHooks: slices.Clone(control.SemanticDecisionHooks),
	}
	out.Revision = settings.Revision
	if !settings.UpdatedAt.IsZero() {
		updatedAt := settings.UpdatedAt
		out.UpdatedAt = &updatedAt
	}
	out.UpdatedBy = openAPIActorRef(settings.UpdatedBy)
	if settings.EnvironmentsWithOwn != nil {
		environments := make([]generated.EnvironmentOwnSettings, len(settings.EnvironmentsWithOwn))
		for i, environment := range settings.EnvironmentsWithOwn {
			fields := make([]generated.SettingField, len(environment.Fields))
			for j, field := range environment.Fields {
				fields[j] = generated.SettingField(field)
			}
			environments[i] = generated.EnvironmentOwnSettings{EnvironmentId: environment.EnvironmentID, Fields: fields}
		}
		out.EnvironmentsWithOwn = &environments
	}
	return out
}

func openAPIHardening(hardening control.Hardening) generated.Hardening {
	return generated.Hardening{
		Mode:                  generated.HardeningMode(hardening.Mode),
		BlockReflectionAbuse:  hardening.BlockReflectionAbuse,
		BlockProcessExecution: hardening.BlockProcessExecution,
		OutsideRequest:        generated.OutsideRequestAction(hardening.OutsideRequest),
	}
}

// openAPIApplicationConfig is the config agents receive with their policy,
// with the members the agent contract names.
func openAPIApplicationConfig(config control.ApplicationConfig) generated.ApplicationConfig {
	out := generated.ApplicationConfig{
		Allowlist: jsonObject(config.Allowlist),
		Hardening: jsonObject(config.Hardening),
		// Settings the product no longer has; no agent reads them, and the
		// agent contract still requires both members.
		AlertDelivery:                 map[string]any{},
		DependencyVulnerabilityPolicy: map[string]any{},
	}
	if config.DecisionModel != nil {
		model := jsonObject(config.DecisionModel)
		out.DecisionModel = &model
	}
	return out
}

// jsonObject turns a config struct into the object its JSON tags describe.
func jsonObject(value any) map[string]any {
	body, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		panic(err)
	}
	return object
}
