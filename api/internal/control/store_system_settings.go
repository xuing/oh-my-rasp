package control

import (
	"context"
	"time"
)

// systemSettingsStore is the memory store's organization-wide settings.
type systemSettingsStore struct {
	systemSettings SystemSettings
}

func (s *MemoryStore) GetSystemSettings(context.Context) (SystemSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneSystemSettings(s.systemSettings), nil
}

func (s *MemoryStore) UpdateSystemSettings(_ context.Context, actorID string, change SystemSettingsChange) (SystemSettings, error) {
	if err := change.Normalize(); err != nil {
		return SystemSettings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next, details := s.systemSettings.Apply(change)
	if len(details) == 0 {
		return cloneSystemSettings(s.systemSettings), nil
	}
	actor := UserActor(actorID, "", "")
	if user, ok := s.users[actorID]; ok {
		actor = UserActor(user.ID, user.Email, user.Name)
	}
	next.UpdatedAt, next.UpdatedBy = s.now().UTC().Truncate(time.Microsecond), &actor
	s.systemSettings = next
	s.audit(actorID, "system_settings.update", "system-settings", details)
	return cloneSystemSettings(next), nil
}

func cloneSystemSettings(settings SystemSettings) SystemSettings {
	if settings.UpdatedBy != nil {
		by := *settings.UpdatedBy
		settings.UpdatedBy = &by
	}
	return settings
}
