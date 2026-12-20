package postgres

import (
	"sync"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// Agents of different environments report the same package at once, some of
// them twice: the package ends as one row per environment, never a duplicate
// and never a lost row.
func TestConcurrentDependencyReportsKeepOneRowPerEnvironment(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Concurrent " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	var agents []control.Agent
	for _, name := range []string{"production", "staging", "canary"} {
		env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: name + "-1", Version: "1"})
		if err != nil {
			t.Fatal(err)
		}
		agents = append(agents, agent)
	}
	reporting := storetest.AsAgentOf(t, store, app)
	// An unattributed legacy-style row waits to be claimed while they race.
	if _, err := store.IngestDependency(reporting, control.Dependency{ApplicationID: app.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agent := agents[i%len(agents)]
			if _, err := store.IngestDependency(reporting, control.Dependency{ApplicationID: app.ID, AgentID: agent.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
				t.Errorf("ingest: %v", err)
			}
		}()
	}
	wg.Wait()
	page, err := store.ListDependencies(admin.In(ctx), control.DependencyQuery{ApplicationID: app.ID})
	if err != nil || page.Total != len(agents) {
		t.Fatalf("expected one row per environment, got %#v (%v)", page, err)
	}
	seen := map[string]bool{}
	for _, dep := range page.Items {
		if dep.EnvironmentID == "" || seen[dep.EnvironmentID] {
			t.Fatalf("every row has its own environment: %#v", page.Items)
		}
		seen[dep.EnvironmentID] = true
	}
}
