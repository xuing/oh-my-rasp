package control

import "context"

// settingsState holds the protection settings each scope stores, keyed by
// scope (EnvironmentID empty for an application's own).
type settingsState struct {
	protectionSettings map[SettingsScope]StoredSettings
}

func (s *MemoryStore) ScopeSettings(_ context.Context, scope SettingsScope) (ScopeSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.settingsScopeExistsLocked(scope); err != nil {
		return ScopeSettings{}, err
	}
	return s.scopeSettingsLocked(scope), nil
}

func (s *MemoryStore) UpdateScopeSettings(_ context.Context, actorID string, scope SettingsScope, patch SettingsPatch) (ScopeSettings, error) {
	change, err := PrepareSettingsPatch(patch)
	if err != nil {
		return ScopeSettings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.settingsScopeExistsLocked(scope); err != nil {
		return ScopeSettings{}, err
	}
	fields, err := ApplySettingsChange(change, s.scopeSettingsLocked(scope))
	if err != nil {
		return ScopeSettings{}, err
	}
	if s.protectionSettings == nil {
		s.protectionSettings = map[SettingsScope]StoredSettings{}
	}
	var editor *SettingsEditor
	if _, ok := s.users[actorID]; ok {
		editor = &SettingsEditor{ID: actorID}
	}
	s.protectionSettings[scope] = StoredSettings{Fields: fields, Revision: s.protectionSettings[scope].Revision + 1, UpdatedBy: editor, UpdatedAt: s.now()}
	s.audit(actorID, "settings.update", scope.ApplicationID, change.AuditDetails(scope))
	return s.scopeSettingsLocked(scope), nil
}

func (s *MemoryStore) ResolveApplicationConfig(_ context.Context, appID string, environmentID string) (ApplicationConfig, error) {
	scope := SettingsScope{ApplicationID: appID, EnvironmentID: environmentID}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.settingsScopeExistsLocked(scope); err != nil {
		return ApplicationConfig{}, err
	}
	return s.resolveApplicationConfigLocked(scope.ApplicationID, scope.EnvironmentID), nil
}

func (s *MemoryStore) resolveApplicationConfigLocked(appID string, environmentID string) ApplicationConfig {
	return s.scopeSettingsLocked(SettingsScope{ApplicationID: appID, EnvironmentID: environmentID}).AgentConfig()
}

func (s *MemoryStore) scopeSettingsLocked(scope SettingsScope) ScopeSettings {
	application := s.storedSettingsLocked(SettingsScope{ApplicationID: scope.ApplicationID})
	var environment StoredSettings
	if scope.EnvironmentID != "" {
		environment = s.storedSettingsLocked(scope)
	}
	return ResolveSettings(scope, application, environment)
}

// storedSettingsLocked returns a copy of a scope's stored settings with its
// editor as the user is now, or no editor once the user is gone (Postgres
// sets updated_by to NULL when the user is deleted).
func (s *MemoryStore) storedSettingsLocked(scope SettingsScope) StoredSettings {
	stored := s.protectionSettings[scope].Clone()
	if stored.UpdatedBy != nil {
		if user, ok := s.users[stored.UpdatedBy.ID]; ok {
			stored.UpdatedBy = &SettingsEditor{ID: user.ID, Name: user.Name, Email: user.Email}
		} else {
			stored.UpdatedBy = nil
		}
	}
	return stored
}

func (s *MemoryStore) settingsScopeExistsLocked(scope SettingsScope) error {
	if _, ok := s.applications[scope.ApplicationID]; !ok {
		return ErrNotFound
	}
	if scope.EnvironmentID != "" {
		if env, ok := s.environments[scope.EnvironmentID]; !ok || env.ApplicationID != scope.ApplicationID {
			return ErrNotFound
		}
	}
	return nil
}

// deleteApplicationSettingsLocked removes what an application and its
// environments store, as the Postgres foreign keys do.
func (s *MemoryStore) deleteApplicationSettingsLocked(appID string) {
	for scope := range s.protectionSettings {
		if scope.ApplicationID == appID {
			delete(s.protectionSettings, scope)
		}
	}
}
