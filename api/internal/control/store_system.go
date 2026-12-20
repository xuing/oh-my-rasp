package control

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func (s *MemoryStore) ListSystemSettings(_ context.Context) ([]SystemSetting, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	settings := make([]SystemSetting, 0, len(s.settings))
	for _, setting := range s.settings {
		settings = append(settings, setting)
	}
	sort.Slice(settings, func(i, j int) bool { return settings[i].Key < settings[j].Key })
	return FilterSystemSettings(settings), nil
}

func (s *MemoryStore) UpsertSystemSetting(_ context.Context, actorID string, setting SystemSetting) (SystemSetting, error) {
	key := normalizeSettingKey(setting.Key)
	if err := ValidateSystemSettingKey(key); err != nil {
		return SystemSetting{}, err
	}
	if setting.Value == nil {
		return SystemSetting{}, fmt.Errorf("%w: setting value is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	setting.Key = key
	setting.UpdatedBy = actorID
	setting.UpdatedAt = s.now()
	s.settings[key] = setting
	s.audit(actorID, "system_settings.upsert", key, map[string]any{"key": key})
	return setting, nil
}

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

func DefaultSystemSettings(now time.Time) []SystemSetting {
	return []SystemSetting{
		{Key: "server.public_url", Value: map[string]any{"url": ""}, UpdatedBy: "system", UpdatedAt: now},
		{Key: "agent.minimum_version", Value: map[string]any{"version": "1.0.0", "enforcement": "warn"}, UpdatedBy: "system", UpdatedAt: now},
		{Key: "events.retention", Value: map[string]any{"attack_days": 180, "performance_days": 30, "dependency_days": 365, "audit_days": 365}, UpdatedBy: "system", UpdatedAt: now},
		{Key: "policy.canary", Value: map[string]any{"default_percent": 25, "auto_promote": false}, UpdatedBy: "system", UpdatedAt: now},
	}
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
