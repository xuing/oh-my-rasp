package httpapi

import (
	"context"
	"encoding/json"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetApplicationSettings(context.Context, generated.GetApplicationSettingsRequestObject) (generated.GetApplicationSettingsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateApplicationSettings(context.Context, generated.UpdateApplicationSettingsRequestObject) (generated.UpdateApplicationSettingsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetEnvironmentSettings(context.Context, generated.GetEnvironmentSettingsRequestObject) (generated.GetEnvironmentSettingsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateEnvironmentSettings(context.Context, generated.UpdateEnvironmentSettingsRequestObject) (generated.UpdateEnvironmentSettingsResponseObject, error) {
	return nil, control.ErrNotImplemented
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
