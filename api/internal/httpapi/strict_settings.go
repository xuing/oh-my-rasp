package httpapi

import (
	"context"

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
