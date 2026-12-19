package control

import (
	"context"
	"sort"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *MemoryStore) ListApplications(_ context.Context, scope tenancy.Scope) ([]Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	apps := make([]Application, 0, len(s.applications))
	for _, app := range s.applications {
		if scope.Allows(app.ID) {
			apps = append(apps, s.applicationViewLocked(app))
		}
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Name < apps[j].Name })
	return apps, nil
}

func (s *MemoryStore) GetApplication(_ context.Context, appID string) (Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.applications[appID]
	if !ok {
		return Application{}, ErrNotFound
	}
	return s.applicationViewLocked(app), nil
}

// applicationViewLocked is what reads show of an application: no secret, its
// environments by name, and its fleet counts.
func (s *MemoryStore) applicationViewLocked(app Application) Application {
	app.SecretPreview, _ = SecretPreview(app.Secret)
	app.Secret = ""
	app.Environments = []Environment{}
	for _, env := range s.environments {
		if env.ApplicationID == app.ID {
			env.Kind = NormalizeEnvironmentKind(env.Kind)
			app.Environments = append(app.Environments, env)
		}
	}
	SortEnvironments(app.Environments)
	now := s.now().UTC()
	for _, agent := range s.agents {
		if agent.ApplicationID != app.ID || !agent.IgnoredAt.IsZero() {
			continue
		}
		app.Fleet.Total++
		if EffectiveAgentStatus(agent.Status, agent.LastSeenAt, now, s.agentOfflineTTL) == "online" {
			app.Fleet.Online++
		}
	}
	return app
}

// CreateApplication stores the application with the environments in
// input.Environments. The request's defaults and validation belong to the
// caller; this enforces only what depends on stored state.
func (s *MemoryStore) CreateApplication(_ context.Context, actorID string, input Application) (Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.applicationNameTakenLocked(input.Name, "") {
		return Application{}, ErrApplicationNameTaken
	}
	// Refuse before the first write, as the database's transaction does.
	named := make(map[string]bool, len(input.Environments))
	for _, env := range input.Environments {
		if named[env.Name] {
			return Application{}, ErrEnvironmentNameTaken
		}
		named[env.Name] = true
	}
	environments := input.Environments
	input.Environments = nil
	input.ID = newID("app")
	input.Secret = newSecret()
	input.SecretVersion = 1
	input.CreatedAt = s.now()
	s.applications[input.ID] = input
	s.seedApplicationSettings(input.ID, "", input.CreatedAt)
	for _, env := range environments {
		env.ID = newID("env")
		env.ApplicationID = input.ID
		env.CreatedAt = input.CreatedAt
		if env.Kind == "" {
			env.Kind = EnvironmentKindOther
		}
		s.environments[env.ID] = env
	}
	s.audit(actorID, "application.create", input.ID, map[string]any{"name": input.Name})
	created := s.applicationViewLocked(input)
	created.Secret = input.Secret
	return created, nil
}

func (s *MemoryStore) UpdateApplication(_ context.Context, actorID string, appID string, patch ApplicationPatch) (Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.applications[appID]
	if !ok {
		return Application{}, ErrNotFound
	}
	changed := map[string]any{}
	if patch.Name != nil {
		if s.applicationNameTakenLocked(*patch.Name, appID) {
			return Application{}, ErrApplicationNameTaken
		}
		app.Name = *patch.Name
		changed["name"] = app.Name
	}
	if patch.Description != nil {
		app.Description = *patch.Description
		changed["description"] = app.Description
	}
	s.applications[appID] = app
	s.audit(actorID, "application.update", appID, changed)
	return s.applicationViewLocked(app), nil
}

// liveApplicationLocked reports whether the application is not deleted.
// Inventory outlives its application until a cleanup removes it, but nothing
// serves it meanwhile.
func (s *MemoryStore) liveApplicationLocked(appID string) bool {
	_, ok := s.applications[appID]
	return ok
}

func (s *MemoryStore) applicationNameTakenLocked(name string, exceptID string) bool {
	for id, existing := range s.applications {
		if id != exceptID && existing.Name == name {
			return true
		}
	}
	return false
}

func (s *MemoryStore) RotateApplicationSecret(_ context.Context, actorID string, appID string, expectedVersion int64) (ApplicationSecret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.applications[appID]
	if !ok {
		return ApplicationSecret{}, ErrNotFound
	}
	if app.SecretVersion != expectedVersion {
		return ApplicationSecret{}, ErrSecretVersionStale
	}
	app.Secret = newSecret()
	app.SecretVersion++
	s.applications[appID] = app
	s.audit(actorID, "application.secret.rotate", appID, map[string]any{"name": app.Name})
	preview, _ := SecretPreview(app.Secret)
	return ApplicationSecret{Secret: app.Secret, Preview: preview, Version: app.SecretVersion}, nil
}

func (s *MemoryStore) DeleteApplication(_ context.Context, actorID string, appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.applications[appID]
	if !ok {
		return ErrNotFound
	}
	delete(s.applications, appID)
	for id, user := range s.users {
		user.AllowedApplicationIDs = user.AllowedApplicationIDs.Without(appID)
		s.users[id] = user
	}
	for id, environment := range s.environments {
		if environment.ApplicationID == appID {
			delete(s.environments, id)
		}
	}
	for id, agent := range s.agents {
		if agent.ApplicationID == appID {
			delete(s.agents, id)
		}
	}
	for id, setting := range s.applicationSettings {
		if setting.ApplicationID == appID {
			delete(s.applicationSettings, id)
		}
	}
	for id, rule := range s.alertRules {
		if rule.ApplicationID == appID {
			delete(s.alertRules, id)
		}
	}
	for id, delivery := range s.alertDeliveries {
		if delivery.ApplicationID == appID {
			delete(s.alertDeliveries, id)
		}
	}
	s.audit(actorID, "application.delete", appID, map[string]any{"name": app.Name})
	return nil
}

func (s *MemoryStore) CreateEnvironment(_ context.Context, actorID string, appID string, input Environment) (Environment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.applications[appID]; !ok {
		return Environment{}, ErrNotFound
	}
	if s.environmentNameTakenLocked(appID, input.Name, "") {
		return Environment{}, ErrEnvironmentNameTaken
	}
	input.ID = newID("env")
	input.ApplicationID = appID
	input.CreatedAt = s.now()
	input.Kind = NormalizeEnvironmentKind(input.Kind)
	s.environments[input.ID] = input
	s.audit(actorID, "environment.create", input.ID, map[string]any{"application_id": appID, "name": input.Name})
	return input, nil
}

func (s *MemoryStore) UpdateEnvironment(_ context.Context, actorID string, appID string, envID string, patch EnvironmentPatch) (Environment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, ok := s.environments[envID]
	if !ok || env.ApplicationID != appID {
		return Environment{}, ErrNotFound
	}
	changed := map[string]any{"application_id": appID}
	if patch.Name != nil {
		if s.environmentNameTakenLocked(appID, *patch.Name, envID) {
			return Environment{}, ErrEnvironmentNameTaken
		}
		env.Name = *patch.Name
		changed["name"] = env.Name
	}
	if patch.Kind != nil {
		env.Kind = NormalizeEnvironmentKind(*patch.Kind)
		changed["kind"] = env.Kind
	}
	s.environments[envID] = env
	s.audit(actorID, "environment.update", envID, changed)
	env.Kind = NormalizeEnvironmentKind(env.Kind)
	return env, nil
}

func (s *MemoryStore) DeleteEnvironment(_ context.Context, actorID string, appID string, envID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, ok := s.environments[envID]
	if !ok || env.ApplicationID != appID {
		return ErrNotFound
	}
	agents := 0
	for _, agent := range s.agents {
		if agent.EnvironmentID == envID {
			agents++
		}
	}
	if agents > 0 {
		return ErrEnvironmentInUse(agents)
	}
	delete(s.environments, envID)
	for key, setting := range s.applicationSettings {
		if setting.EnvironmentID == envID {
			delete(s.applicationSettings, key)
		}
	}
	for id, finding := range s.baselineFindings {
		if finding.EnvironmentID == envID {
			delete(s.baselineFindings, id)
		}
	}
	s.audit(actorID, "environment.delete", envID, map[string]any{"application_id": appID, "name": env.Name})
	return nil
}

func (s *MemoryStore) environmentNameTakenLocked(appID string, name string, exceptID string) bool {
	for id, existing := range s.environments {
		if id != exceptID && existing.ApplicationID == appID && existing.Name == name {
			return true
		}
	}
	return false
}
