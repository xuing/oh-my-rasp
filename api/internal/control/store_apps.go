package control

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

func (s *MemoryStore) ListApplications(_ context.Context) ([]Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	apps := make([]Application, 0, len(s.applications))
	for _, app := range s.applications {
		// The secret is shown once, on create and rotate; the Postgres store
		// keeps only its hash.
		app.Secret = ""
		apps = append(apps, app)
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Name < apps[j].Name })
	return apps, nil
}

func (s *MemoryStore) CreateApplication(_ context.Context, actorID string, input Application) (Application, error) {
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" {
		return Application{}, fmt.Errorf("%w: application name is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.applications {
		if existing.Name == input.Name {
			return Application{}, ErrApplicationNameTaken
		}
	}
	input.ID = newID("app")
	input.Secret = newSecret()
	input.CreatedAt = s.now()
	input.EnvironmentIDs = []string{}
	s.applications[input.ID] = input
	s.seedApplicationSettings(input.ID, "", input.CreatedAt)
	s.audit(actorID, "application.create", input.ID, map[string]any{"name": input.Name})
	return input, nil
}

func (s *MemoryStore) RotateApplicationSecret(_ context.Context, actorID string, appID string) (Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.applications[appID]
	if !ok {
		return Application{}, ErrNotFound
	}
	app.Secret = newSecret()
	s.applications[appID] = app
	s.audit(actorID, "application.secret.rotate", appID, map[string]any{"name": app.Name})
	return app, nil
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
	for id, dependency := range s.dependencies {
		if dependency.ApplicationID == appID {
			delete(s.dependencies, id)
		}
	}
	for id, finding := range s.baselineFindings {
		if finding.ApplicationID == appID {
			delete(s.baselineFindings, id)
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
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" {
		return Environment{}, fmt.Errorf("%w: environment name is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.applications[appID]
	if !ok {
		return Environment{}, ErrNotFound
	}
	for _, existing := range s.environments {
		if existing.ApplicationID == appID && existing.Name == input.Name {
			return Environment{}, ErrEnvironmentNameTaken
		}
	}
	input.ID = newID("env")
	input.ApplicationID = appID
	input.CreatedAt = s.now()
	if input.Kind == "" {
		input.Kind = "custom"
	}
	s.environments[input.ID] = input
	app.EnvironmentIDs = append(app.EnvironmentIDs, input.ID)
	s.applications[appID] = app
	s.audit(actorID, "environment.create", input.ID, map[string]any{"application_id": appID, "name": input.Name})
	return input, nil
}
