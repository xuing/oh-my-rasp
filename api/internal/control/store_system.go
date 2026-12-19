package control

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func (s *MemoryStore) seedApplicationSettings(appID string, environmentID string, updatedAt time.Time) {
	for _, setting := range DefaultApplicationSettings(appID, environmentID, updatedAt) {
		s.applicationSettings[applicationSettingMapKey(setting.ApplicationID, setting.EnvironmentID, setting.Key)] = setting
	}
}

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

func (s *MemoryStore) ListApplicationSettings(_ context.Context, appID string, environmentID string) ([]ApplicationSetting, error) {
	appID = strings.TrimSpace(appID)
	environmentID = strings.TrimSpace(environmentID)
	if appID == "" {
		return nil, fmt.Errorf("%w: application id is required", ErrInvalid)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.applications[appID]; !ok {
		return nil, ErrNotFound
	}
	if environmentID != "" {
		env, ok := s.environments[environmentID]
		if !ok || env.ApplicationID != appID {
			return nil, ErrNotFound
		}
	}
	settings := make([]ApplicationSetting, 0, len(MovedApplicationSettingKeys()))
	for _, key := range MovedApplicationSettingKeys() {
		setting := s.effectiveApplicationSettingLocked(appID, environmentID, key)
		settings = append(settings, setting)
	}
	sort.Slice(settings, func(i, j int) bool { return settings[i].Key < settings[j].Key })
	return settings, nil
}

func (s *MemoryStore) UpsertApplicationSetting(_ context.Context, actorID string, setting ApplicationSetting) (ApplicationSetting, error) {
	setting.ApplicationID = strings.TrimSpace(setting.ApplicationID)
	setting.EnvironmentID = strings.TrimSpace(setting.EnvironmentID)
	setting.Key = normalizeSettingKey(setting.Key)
	if setting.ApplicationID == "" {
		return ApplicationSetting{}, fmt.Errorf("%w: application id is required", ErrInvalid)
	}
	if !isApplicationScopedSetting(setting.Key) {
		return ApplicationSetting{}, fmt.Errorf("%w: setting key is not application-scoped", ErrInvalid)
	}
	if setting.Value == nil {
		return ApplicationSetting{}, fmt.Errorf("%w: setting value is required", ErrInvalid)
	}
	setting.Value = copyStringAnyMap(setting.Value)
	if err := ValidateApplicationSettingValue(setting.Key, setting.Value); err != nil {
		return ApplicationSetting{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.applications[setting.ApplicationID]; !ok {
		return ApplicationSetting{}, ErrNotFound
	}
	if setting.EnvironmentID != "" {
		env, ok := s.environments[setting.EnvironmentID]
		if !ok || env.ApplicationID != setting.ApplicationID {
			return ApplicationSetting{}, ErrNotFound
		}
	}
	setting.Value = copyStringAnyMap(setting.Value)
	if setting.Key == SettingKeyDecisionModel {
		if existing, ok := s.applicationSettings[applicationSettingMapKey(setting.ApplicationID, setting.EnvironmentID, setting.Key)]; ok {
			MergeDecisionModelSecret(setting.Value, existing.Value)
		} else {
			MergeDecisionModelSecret(setting.Value, nil)
		}
	}
	setting.UpdatedBy = actorID
	setting.UpdatedAt = s.now()
	s.applicationSettings[applicationSettingMapKey(setting.ApplicationID, setting.EnvironmentID, setting.Key)] = setting
	s.audit(actorID, "application_settings.upsert", setting.ApplicationID, map[string]any{"environment_id": setting.EnvironmentID, "key": setting.Key})
	return setting, nil
}

func (s *MemoryStore) ResolveApplicationConfig(_ context.Context, appID string, environmentID string) (ApplicationConfig, error) {
	appID = strings.TrimSpace(appID)
	environmentID = strings.TrimSpace(environmentID)
	if appID == "" {
		return ApplicationConfig{}, fmt.Errorf("%w: application id is required", ErrInvalid)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.applications[appID]; !ok {
		return ApplicationConfig{}, ErrNotFound
	}
	if environmentID != "" {
		env, ok := s.environments[environmentID]
		if !ok || env.ApplicationID != appID {
			return ApplicationConfig{}, ErrNotFound
		}
	}
	return s.resolveApplicationConfigLocked(appID, environmentID), nil
}

func (s *MemoryStore) resolveApplicationConfigLocked(appID string, environmentID string) ApplicationConfig {
	settings := map[string]ApplicationSetting{
		"protection.allowlist":            s.effectiveApplicationSettingLocked(appID, environmentID, "protection.allowlist"),
		"protection.hardening":            s.effectiveApplicationSettingLocked(appID, environmentID, "protection.hardening"),
		"alerts.delivery":                 s.effectiveApplicationSettingLocked(appID, environmentID, "alerts.delivery"),
		"dependency.vulnerability_policy": s.effectiveApplicationSettingLocked(appID, environmentID, "dependency.vulnerability_policy"),
	}
	s.attachSavedDecisionModelLocked(settings, appID, environmentID)
	return ApplicationConfigFromSettings(settings)
}

func (s *MemoryStore) effectiveApplicationSettingLocked(appID string, environmentID string, key string) ApplicationSetting {
	application, appFound := s.applicationSettings[applicationSettingMapKey(appID, "", key)]
	if appFound {
		application.Value = copyStringAnyMap(application.Value)
		if normalizeSettingKey(key) == "protection.hardening" {
			application.Value = DefaultHardeningMembers(application.Value)
		}
	} else {
		application = DefaultApplicationSetting(appID, environmentID, key, s.now())
	}
	if environmentID != "" {
		if setting, ok := s.applicationSettings[applicationSettingMapKey(appID, environmentID, key)]; ok {
			setting.Value = copyStringAnyMap(setting.Value)
			if normalizeSettingKey(key) == "protection.hardening" {
				setting.Value, setting.Inherited = InheritHardeningMembers(setting.Value, application.Value)
			}
			MarkDecisionModelInheritance(&setting, environmentID, appFound, true)
			return setting
		}
		if normalizeSettingKey(key) == "protection.hardening" {
			application.Inherited = InheritableHardeningMembers()
		}
	}
	MarkDecisionModelInheritance(&application, environmentID, appFound, false)
	return application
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
		// in place: here each still owes its retraction (see purgeEvent).
		now := s.now().UTC()
		removed := map[string]bool{}
		for id, event := range s.events {
			if event.PurgedAt == nil && event.OccurredAt.Before(request.Before) && cleanupApplicationMatches(request.ApplicationID, event.ApplicationID) {
				report.Counts["events"]++
				if !request.DryRun {
					purgeEvent(&event, now)
					s.events[id] = event
					removed[id] = true
				}
			}
		}
		// An event's deliveries go with it, uncounted, as Postgres cascades them.
		for id, delivery := range s.alertDeliveries {
			if removed[delivery.EventID] {
				delete(s.alertDeliveries, id)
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

// ParseOutsideRequest returns "block" or "log" for a word every agent line accepts, and "" for
// anything else. The grammar is the agents' (OutsideRequest.parse: String.trim, then
// toLowerCase(Locale.ROOT)) and the daemon's (OutsideRequest::parse): characters up to U+0020
// around the word are trimmed, nothing wider, and letters are compared lowercased (the Kelvin sign
// lowercases to k in all four readers).
func ParseOutsideRequest(text string) string {
	switch strings.ToLower(strings.TrimFunc(text, func(r rune) bool { return r <= ' ' })) {
	case "block":
		return "block"
	case "log":
		return "log"
	}
	return ""
}

// InheritHardeningMembers fills the members of an environment's protection.hardening that its row
// does not carry from the application's value (or the default): an environment row stored before
// outside_request existed, or saved without it, inherits the application's setting instead of
// silently meaning block. It returns env, changed in place, and the names of the members it filled
// in (ApplicationSetting.Inherited), so a reader can tell an inherited value from the row's own.
func InheritHardeningMembers(env map[string]any, application map[string]any) (map[string]any, []string) {
	if env == nil {
		return env, nil
	}
	var inheritedNames []string
	if _, ok := env["outside_request"]; !ok {
		if inherited, ok := application["outside_request"]; ok {
			env["outside_request"] = inherited
			inheritedNames = append(inheritedNames, "outside_request")
		}
	}
	return env, inheritedNames
}

// InheritableHardeningMembers lists the members of protection.hardening an environment can inherit.
// An environment with no row of its own inherits all of them.
func InheritableHardeningMembers() []string {
	return []string{"outside_request"}
}

// DefaultHardeningMembers fills an application's protection.hardening members its row does not
// carry with the defaults: a row stored before outside_request existed means the default, block.
func DefaultHardeningMembers(application map[string]any) map[string]any {
	filled, _ := InheritHardeningMembers(application, DefaultApplicationSettingValue("protection.hardening"))
	return filled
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

func applicationSettingMapKey(appID string, environmentID string, key string) string {
	return strings.TrimSpace(appID) + "\x00" + strings.TrimSpace(environmentID) + "\x00" + normalizeSettingKey(key)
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
