package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetSystemSettings(ctx context.Context, _ generated.GetSystemSettingsRequestObject) (generated.GetSystemSettingsResponseObject, error) {
	settings, err := s.server.store.GetSystemSettings(ctx)
	if err != nil {
		return nil, err
	}
	return generated.GetSystemSettings200JSONResponse(openAPISystemSettings(settings)), nil
}

func (s *strictServer) UpdateSystemSettings(ctx context.Context, request generated.UpdateSystemSettingsRequestObject) (generated.UpdateSystemSettingsResponseObject, error) {
	body := request.Body
	current, err := s.server.store.GetSystemSettings(ctx)
	if err != nil {
		return nil, err
	}
	change := control.SystemSettingsChange{
		ExpectedRevision:    current.Revision,
		PublicURL:           control.SettingChange{Set: body.PublicUrl},
		AgentMinimumVersion: control.SettingChange{Set: body.AgentMinimumVersion},
	}
	if body.Clear != nil {
		for _, member := range *body.Clear {
			switch member {
			case generated.PublicUrl:
				change.PublicURL.Clear = true
			case generated.AgentMinimumVersion:
				change.AgentMinimumVersion.Clear = true
			}
		}
	}
	settings, err := s.server.store.UpdateSystemSettings(ctx, change)
	if err != nil {
		return nil, err
	}
	return generated.UpdateSystemSettings200JSONResponse(openAPISystemSettings(settings)), nil
}

// openAPISystemSettings leaves out what is not set.
func openAPISystemSettings(settings control.SystemSettings) generated.SystemSettings {
	var out generated.SystemSettings
	if settings.PublicURL != "" {
		out.PublicUrl = &settings.PublicURL
	}
	if settings.AgentMinimumVersion != "" {
		out.AgentMinimumVersion = &settings.AgentMinimumVersion
	}
	if settings.UpdatedBy != nil {
		out.UpdatedBy, out.UpdatedAt = openAPIActorRef(settings.UpdatedBy), &settings.UpdatedAt
	}
	return out
}
