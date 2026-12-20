package postgres

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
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
		agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: name + "-1", Version: "1"})
		if err != nil {
			t.Fatal(err)
		}
		agents = append(agents, agent)
	}
	// An unattributed legacy-style row waits to be claimed while they race.
	if _, err := store.IngestDependency(ctx, control.Dependency{ApplicationID: app.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agent := agents[i%len(agents)]
			if _, err := store.IngestDependency(ctx, control.Dependency{ApplicationID: app.ID, AgentID: agent.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
				t.Errorf("ingest: %v", err)
			}
		}()
	}
	wg.Wait()
	page, err := store.ListDependencies(ctx, control.DependencyQuery{ApplicationID: app.ID})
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

// A report that passed authorization while its agent is being deleted waits
// for the deletion and is then refused as for any unknown agent: it neither
// fails on a foreign key nor writes a row without the agent.
func TestReportsWaitForAnAgentDeletionInFlight(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Deleting " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "production"})
	if err != nil {
		t.Fatal(err)
	}
	reports := map[string]func(agentID string) error{
		"dependency": func(agentID string) error {
			_, err := store.IngestDependency(ctx, control.Dependency{ApplicationID: app.ID, AgentID: agentID, Name: "lib", Version: "1", Ecosystem: "maven"})
			return err
		},
		"baseline finding": func(agentID string) error {
			_, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
				ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agentID, CheckID: "check", Title: "Check", Severity: "low", Status: "failed",
			})
			return err
		},
	}
	for name, report := range reports {
		t.Run(name, func(t *testing.T) {
			agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "doomed", Version: "1"})
			if err != nil {
				t.Fatal(err)
			}
			deletion, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer rollback(deletion)
			if _, err := deletion.ExecContext(ctx, `DELETE FROM agents WHERE id = $1`, agent.ID); err != nil {
				t.Fatal(err)
			}
			var deleter string
			if err := deletion.QueryRowContext(ctx, `SELECT pg_current_xact_id()::xid::text`).Scan(&deleter); err != nil {
				t.Fatal(err)
			}
			answered := make(chan error, 1)
			go func() { answered <- report(agent.ID) }()
			waitUntilWaitingFor(t, store, deleter)
			if err := deletion.Commit(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-answered:
				if !errors.Is(err, control.ErrAgentNotFound) {
					t.Fatalf("a report that waited for the agent's deletion answered %v, want agent not found", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the report never finished")
			}
		})
	}
}

// waitUntilWaitingFor returns once some backend waits for the transaction
// with the given xid to end, as a writer does on a row that transaction holds.
func waitUntilWaitingFor(t *testing.T, store *Store, xid string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := store.db.QueryRowContext(t.Context(),
			`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'transactionid' AND NOT granted AND transactionid = $1::text::xid)`, xid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("nothing is waiting for transaction %s", xid)
}
