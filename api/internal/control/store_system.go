package control

import (
	"context"
	"fmt"
	"strings"
	"time"
)

func (s *MemoryStore) MaintenanceCleanup(_ context.Context, actorID string, request MaintenanceCleanupRequest) (MaintenanceCleanupReport, error) {
	request, err := NormalizeMaintenanceCleanupRequest(request)
	if err != nil {
		return MaintenanceCleanupReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	report := MaintenanceCleanupReport{
		ApplicationID: request.ApplicationID,
		Before:        request.Before,
		DryRun:        request.DryRun,
		Counts: map[string]int{
			"events":                   0,
			"dependencies":             0,
			"baseline_findings":        0,
			"alert_deliveries":         0,
			"clickhouse_events":        0,
			"clickhouse_event_details": 0,
			"clickhouse_rollups":       0,
		},
	}
	if request.IncludeAlertDeliveries {
		for id, delivery := range s.alertDeliveries {
			if delivery.CreatedAt.Before(request.Before) && cleanupApplicationMatches(request.ApplicationID, delivery.ApplicationID) {
				report.Counts["alert_deliveries"]++
				if !request.DryRun {
					delete(s.alertDeliveries, id)
				}
			}
		}
	}
	if request.IncludeEvents {
		// Cleanup purges what it selects, as Postgres does, and leaves purged rows
		// in place: here each still owes its retraction (see purgeEventLocked).
		// A purged event's deliveries go with it, uncounted.
		now := s.now().UTC()
		for id, event := range s.events {
			if event.PurgedAt == nil && event.OccurredAt.Before(request.Before) && cleanupApplicationMatches(request.ApplicationID, event.ApplicationID) {
				report.Counts["events"]++
				if !request.DryRun {
					s.purgeEventLocked(&event, now)
					s.events[id] = event
				}
			}
		}
	}
	if request.IncludeDependencies {
		for id, dep := range s.dependencies {
			if dep.ObservedAt.Before(request.Before) && cleanupApplicationMatches(request.ApplicationID, dep.ApplicationID) {
				report.Counts["dependencies"]++
				if !request.DryRun {
					delete(s.dependencies, id)
				}
			}
		}
	}
	if request.IncludeBaselineFindings {
		for id, finding := range s.baselineFindings {
			if finding.ObservedAt.Before(request.Before) && cleanupApplicationMatches(request.ApplicationID, finding.ApplicationID) {
				report.Counts["baseline_findings"]++
				if !request.DryRun {
					delete(s.baselineFindings, id)
				}
			}
		}
	}
	if !request.DryRun {
		s.audit(actorID, "maintenance.cleanup", "operational-data", map[string]any{
			"application_id": request.ApplicationID,
			"before":         request.Before.Format(time.RFC3339),
			"counts":         report.Counts,
		})
	}
	return report, nil
}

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

func NormalizeMaintenanceCleanupRequest(request MaintenanceCleanupRequest) (MaintenanceCleanupRequest, error) {
	request.ApplicationID = strings.TrimSpace(request.ApplicationID)
	request.Confirmation = strings.TrimSpace(request.Confirmation)
	if request.Before.IsZero() {
		return MaintenanceCleanupRequest{}, fmt.Errorf("%w: cleanup cutoff is required", ErrInvalid)
	}
	request.Before = request.Before.UTC()
	if !request.DryRun && request.Confirmation != "CLEAR_OPERATIONAL_DATA" {
		return MaintenanceCleanupRequest{}, fmt.Errorf("%w: destructive cleanup requires confirmation", ErrInvalid)
	}
	if !request.IncludeEvents && !request.IncludeDependencies && !request.IncludeBaselineFindings && !request.IncludeAlertDeliveries {
		return MaintenanceCleanupRequest{}, fmt.Errorf("%w: cleanup requires at least one data class", ErrInvalid)
	}
	return request, nil
}

func cleanupApplicationMatches(scope string, applicationID string) bool {
	return scope == "" || scope == applicationID
}

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
