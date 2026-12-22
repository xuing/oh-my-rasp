package control

import (
	"strings"
)

func isApplicationScopedSetting(key string) bool {
	key = normalizeSettingKey(key)
	for _, candidate := range MovedApplicationSettingKeys() {
		if key == candidate {
			return true
		}
	}
	return false
}

func IsApplicationScopedSetting(key string) bool {
	return isApplicationScopedSetting(key)
}

// NormalizeMaintenanceCleanupRequest holds a cleanup request to what the
// store takes: a cutoff, a class, and the confirmation unless it is a dry
// run.
func NormalizeMaintenanceCleanupRequest(request MaintenanceCleanupRequest) (MaintenanceCleanupRequest, error) {
	if request.Before.IsZero() {
		return MaintenanceCleanupRequest{}, InvalidField("/before", FieldRequired, "is required")
	}
	request.Before = request.Before.UTC()
	if !request.DryRun && request.Confirmation != CleanupConfirmation {
		return MaintenanceCleanupRequest{}, InvalidField("/confirmation", FieldInvalid, "must be "+CleanupConfirmation+" to apply a cleanup")
	}
	if !request.IncludeEvents && !request.IncludeDependencies && !request.IncludeBaselineFindings && !request.IncludeAlertDeliveries {
		return MaintenanceCleanupRequest{}, InvalidField("/classes", FieldRequired, "must name at least one class")
	}
	return request, nil
}

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
