package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func newApplicationWithEnvironment(t *testing.T, store *Store, admin storetest.Actor) (control.Application, control.Environment) {
	t.Helper()
	app, err := store.CreateApplication(admin.In(t.Context()), control.Application{
		Name:         "Locks " + control.NewID("app"),
		Environments: []control.Environment{{Name: "production", Kind: "production"}},
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	return app, app.Environments[0]
}

// A registration that arrives while an environment deletion is in flight
// finds the environment gone once the deletion commits.
func TestPostgresRegistrationWaitsForAnEnvironmentDeletionInFlight(t *testing.T) {
	store, admin := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, admin)
	registrar := newWorker(t, store)
	holder := holdInstallation(t, store)
	registration := pending(func() error {
		_, err := storetest.RegisterAgent(t.Context(), registrar, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"})
		return err
	})
	requireBlocked(t, store, "registration", holder, registrar, registration)
	if _, err := holder.tx.ExecContext(t.Context(), `DELETE FROM environments WHERE id = $1`, env.ID); err != nil {
		t.Fatal(err)
	}
	if err := holder.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "registration", registration); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("registering into a deleted environment: expected ErrNotFound, got %v", err)
	}
}

// An environment deletion that arrives while a registration is in flight
// finds the registered agent once the registration commits, and refuses.
func TestPostgresEnvironmentDeletionWaitsForARegistrationInFlight(t *testing.T) {
	store, admin := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, admin)
	deleter := newWorker(t, store)
	registration := holdInstallation(t, store)
	deletion := pending(func() error { return deleter.DeleteEnvironment(admin.In(t.Context()), app.ID, env.ID) })
	requireBlocked(t, store, "environment deletion", registration, deleter, deletion)
	if _, err := registration.tx.ExecContext(t.Context(), `
		INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
		VALUES ($1, $2, $3, 'racer', 'java', '1.0.0', 'online', now())`, control.NewID("agt"), app.ID, env.ID); err != nil {
		t.Fatal(err)
	}
	if err := registration.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	err := requireFinished(t, "environment deletion", deletion)
	if !errors.Is(err, control.ErrConflict) {
		t.Fatalf("an environment that gained an agent: expected the in-use conflict, got %v", err)
	}
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict != control.ErrEnvironmentInUse(1) {
		t.Fatalf("expected the conflict naming one agent, got %#v", err)
	}
}

// An application deletion that waits for a registration in flight still
// lands, and the application's secret stops working.
func TestPostgresApplicationDeletionWaitsForARegistrationInFlight(t *testing.T) {
	store, admin := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, admin)
	deleter := newWorker(t, store)
	registration := holdInstallation(t, store)
	deletion := pending(func() error { return deleter.DeleteApplication(admin.In(t.Context()), app.ID) })
	requireBlocked(t, store, "application deletion behind a registration", registration, deleter, deletion)
	if err := registration.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "application deletion", deletion); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	if _, err := storetest.RegisterAgent(t.Context(), store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering into a deleted application: expected ErrUnauthorized, got %v", err)
	}
}

// Rotations racing on one version, parked together behind a write in flight,
// are decided when it commits: one wins, every other
// answers the stale-version conflict, and the winner's secret is the stored one.
func TestPostgresConcurrentRotationsHaveOneWinner(t *testing.T) {
	store, admin := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, admin)
	const racers = 4
	workers := make([]worker, racers)
	for i := range workers {
		workers[i] = newWorker(t, store)
	}
	holder := holdInstallation(t, store)
	secrets := make([]control.ApplicationSecret, racers)
	done := make([]chan error, racers)
	for i, w := range workers {
		done[i] = pending(func() (err error) {
			secrets[i], err = w.RotateApplicationSecret(admin.In(t.Context()), app.ID, 1)
			return err
		})
	}
	for i, w := range workers {
		requireBlocked(t, store, fmt.Sprintf("rotation %d", i), holder, w, done[i])
	}
	if err := holder.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	winner := -1
	for i := range workers {
		err := requireFinished(t, fmt.Sprintf("rotation %d", i), done[i])
		switch {
		case err == nil && winner < 0:
			winner = i
		case err == nil:
			t.Fatalf("rotations %d and %d both won version 1", winner, i)
		case !errors.Is(err, control.ErrSecretVersionStale):
			t.Fatalf("rotation %d lost with %v, expected the stale-version conflict", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no rotation won")
	}
	read, err := store.GetApplication(t.Context(), app.ID)
	if err != nil || read.SecretVersion != 2 || secrets[winner].Version != 2 || read.SecretPreview != secrets[winner].Preview {
		t.Fatalf("the version must advance once to the winner's, got %#v (%v) for %#v", read, err, secrets[winner])
	}
	if _, err := storetest.RegisterAgent(t.Context(), store, app.ID, secrets[winner].Secret, control.Agent{EnvironmentID: env.ID, Hostname: "winner-1", Version: "1.0.0"}); err != nil {
		t.Fatalf("the winner's secret must be the stored one: %v", err)
	}
	if _, err := storetest.RegisterAgent(t.Context(), store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "first-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the first secret must stop working, got %v", err)
	}
}

func TestPostgresStoredEnvironmentKindsOutsideTheEnumReadAsOther(t *testing.T) {
	store, admin := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, admin)
	ctx := t.Context()
	for _, stored := range []string{"custom", "Production", "qa", ""} {
		if _, err := store.db.ExecContext(ctx, `UPDATE environments SET kind = $1 WHERE id = $2`, stored, env.ID); err != nil {
			t.Fatal(err)
		}
		read, err := store.GetApplication(ctx, app.ID)
		if err != nil || len(read.Environments) != 1 || read.Environments[0].Kind != "other" {
			t.Fatalf("stored kind %q must read as other, got %#v (%v)", stored, read.Environments, err)
		}
		rename := "renamed"
		updated, err := editEnvironment(admin.In(ctx), store, app.ID, env.ID, control.EnvironmentPatch{Name: &rename})
		if err != nil || updated.Kind != "other" {
			t.Fatalf("stored kind %q must read as other after an update, got %#v (%v)", stored, updated, err)
		}
		rename = "production"
		if _, err := editEnvironment(admin.In(ctx), store, app.ID, env.ID, control.EnvironmentPatch{Name: &rename}); err != nil {
			t.Fatal(err)
		}
	}
}

// A write that violates an integrity constraint answers a domain error, never
// the driver's.
func TestPostgresApplicationWritesMapConstraintViolations(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	name := "Named " + control.NewID("app")
	if _, err := store.CreateApplication(admin.In(ctx), control.Application{Name: name}); err != nil {
		t.Fatal(err)
	}
	app, env := newApplicationWithEnvironment(t, store, admin)
	if _, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: env.Name, Kind: "test"}); !errors.Is(err, control.ErrConflict) {
		t.Fatalf("duplicate environment: expected ErrConflict, got %v", err)
	}
	taken := name
	if _, err := editApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Name: &taken}); !errors.Is(err, control.ErrConflict) {
		t.Fatalf("duplicate application name: expected ErrConflict, got %v", err)
	}
}

// An application read shows one moment: the fleet counts and the
// environments come from the same snapshot even when the agent and the
// environment are deleted while the read is between its statements.
func TestPostgresApplicationReadsShowOneSnapshot(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	app, env := newApplicationWithEnvironment(t, store, admin)
	if _, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "snap-1", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func(*Store) (control.Application, error){
		"get": func(s *Store) (control.Application, error) { return s.GetApplication(ctx, app.ID) },
		"list": func(s *Store) (control.Application, error) {
			apps, err := s.ListApplications(ctx, tenancy.All())
			for _, listed := range apps {
				if listed.ID == app.ID {
					return listed, err
				}
			}
			return control.Application{}, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			reader := newWorker(t, store)
			// Holding the environments table parks the read after the statement
			// that counts the fleet; what the holder commits lands in between.
			holder := beginLocked(t, store, `LOCK TABLE environments IN ACCESS EXCLUSIVE MODE`)
			var got control.Application
			done := pending(func() (err error) {
				got, err = read(reader.Store)
				return err
			})
			requireBlocked(t, store, "application read", holder, reader, done)
			if _, err := holder.tx.ExecContext(ctx, `DELETE FROM agents WHERE application_id = $1`, app.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := holder.tx.ExecContext(ctx, `DELETE FROM environments WHERE id = $1`, env.ID); err != nil {
				t.Fatal(err)
			}
			if err := holder.tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := requireFinished(t, "application read", done); err != nil {
				t.Fatal(err)
			}
			before := got.Fleet.Total == 1 && len(got.Environments) == 1
			after := got.Fleet.Total == 0 && len(got.Environments) == 0
			if !before && !after {
				t.Fatalf("the read mixes two moments: %d agents with %d environments", got.Fleet.Total, len(got.Environments))
			}
			// Put the deleted rows back for the next round.
			var err error
			env, err = store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "production", Kind: "production"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "snap-2", Version: "1.0.0"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func listedApplication(t *testing.T, store control.Store, scope tenancy.Scope, id string) (control.Application, bool) {
	t.Helper()
	apps, err := store.ListApplications(t.Context(), scope)
	if err != nil {
		t.Fatalf("list applications: %v", err)
	}
	for _, app := range apps {
		if app.ID == id {
			return app, true
		}
	}
	return control.Application{}, false
}

// TestPostgresStoreReadsApplications checks what a read shows of an
// application: its environments by name with their kinds, fleet counts of
// agents that are not ignored (online only while the agent reports online), the
// secret never, and only the applications in the caller's scope.
func TestPostgresStoreReadsApplications(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	created, err := store.CreateApplication(admin.In(ctx), control.Application{
		Name:        "Reads " + control.NewID("app"),
		Description: "Shown in lists",
		Environments: []control.Environment{
			{Name: "staging", Kind: control.EnvironmentKindStaging},
			{Name: "production", Kind: control.EnvironmentKindProduction},
		},
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	other, err := store.CreateApplication(admin.In(ctx), control.Application{
		Name:         "Reads other " + control.NewID("app"),
		Environments: []control.Environment{{Name: "b", Kind: "test"}, {Name: "B", Kind: "test"}, {Name: "a", Kind: "test"}},
	})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	// Names order by byte, in a create answer and in a read.
	otherRead, err := store.GetApplication(ctx, other.ID)
	if err != nil {
		t.Fatalf("get second application: %v", err)
	}
	for _, app := range []control.Application{other, otherRead} {
		var order []string
		for _, env := range app.Environments {
			order = append(order, env.Name)
		}
		if !reflect.DeepEqual(order, []string{"B", "a", "b"}) {
			t.Fatalf("environments must order by byte, got %v", order)
		}
	}
	if preview, _ := control.SecretPreview(created.Secret); created.Secret == "" || created.SecretVersion != 1 || created.SecretPreview != preview || preview == "" {
		t.Fatalf("create must return the secret once with version 1, got %#v", created)
	}
	if len(created.Environments) != 2 || created.Environments[0].Name != "production" || created.Environments[1].Name != "staging" {
		t.Fatalf("create must return its environments by name, as a read does, got %#v", created.Environments)
	}

	got, err := store.GetApplication(ctx, created.ID)
	if err != nil {
		t.Fatalf("get application: %v", err)
	}
	if got.Secret != "" || got.SecretPreview != created.SecretPreview || got.SecretVersion != 1 || got.Description != "Shown in lists" {
		t.Fatalf("get must show the preview and never the secret, got %#v", got)
	}
	var names, kinds []string
	for _, env := range got.Environments {
		names, kinds = append(names, env.Name), append(kinds, env.Kind)
		if env.ApplicationID != created.ID || env.ID == "" || env.CreatedAt.IsZero() {
			t.Fatalf("incomplete environment %#v", env)
		}
	}
	if !reflect.DeepEqual(names, []string{"production", "staging"}) || !reflect.DeepEqual(kinds, []string{"production", "staging"}) {
		t.Fatalf("environments must read by name with their kinds, got %v %v", names, kinds)
	}
	if got.Fleet != (control.FleetCounts{}) {
		t.Fatalf("an application without agents has an empty fleet, got %#v", got.Fleet)
	}
	for _, id := range []string{"app_missing", ""} {
		if _, err := store.GetApplication(ctx, id); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("application %q: expected ErrNotFound, got %v", id, err)
		}
	}

	envID := got.Environments[0].ID
	var agents []control.Agent
	for _, host := range []string{"online-1", "degraded-1", "offline-1", "ignored-1"} {
		agent, err := storetest.RegisterAgent(ctx, store, created.ID, created.Secret, control.Agent{EnvironmentID: envID, Hostname: host, Version: "1.0.0"})
		if err != nil {
			t.Fatalf("register %s: %v", host, err)
		}
		agents = append(agents, agent)
	}
	reporting := storetest.AsAgentOf(t, store, created)
	for i, status := range map[int]string{1: "degraded", 2: "offline"} {
		if _, err := store.HeartbeatAgent(reporting, agents[i].ID, status); err != nil {
			t.Fatalf("heartbeat: %v", err)
		}
	}
	if _, err := store.UpdateAgent(admin.In(ctx), agents[3].ID, control.AgentPatch{ExpectedRevision: agents[3].Revision, Ignored: new(true)}); err != nil {
		t.Fatalf("ignore agent: %v", err)
	}
	listed, ok := listedApplication(t, store, tenancy.All(), created.ID)
	if !ok {
		t.Fatal("the application is not listed")
	}
	if listed.Fleet != (control.FleetCounts{Total: 3, Online: 2}) {
		t.Fatalf("fleet counts agents that are not ignored, and as online those whose connectivity is (a degraded one is), got %#v", listed.Fleet)
	}
	if listed.Secret != "" || len(listed.Environments) != 2 {
		t.Fatalf("list must carry environments and no secret, got %#v", listed)
	}

	if _, ok := listedApplication(t, store, tenancy.Only(created.ID), other.ID); ok {
		t.Fatal("an application outside the scope was listed")
	}
	if _, ok := listedApplication(t, store, tenancy.Only(created.ID), created.ID); !ok {
		t.Fatal("an application inside the scope was not listed")
	}
	if _, ok := listedApplication(t, store, tenancy.Only(), created.ID); ok {
		t.Fatal("an empty scope grants no application")
	}
}

// TestPostgresStoreCreatesApplicationsAtomically checks that an application
// whose initial environments cannot all be stored is refused whole: two
// environments of one name are a conflict on the environment's name, and
// nothing is left behind, not even the application's own name.
func TestPostgresStoreCreatesApplicationsAtomically(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	name := "Atomic " + control.NewID("app")
	_, err := store.CreateApplication(admin.In(ctx), control.Application{Name: name, Environments: []control.Environment{
		{Name: "qa", Kind: "test"}, {Name: "qa", Kind: "staging"},
	}})
	requireConflict(t, "duplicate initial environments", err, control.ErrEnvironmentNameTaken)
	apps, err := store.ListApplications(ctx, tenancy.All())
	if err != nil {
		t.Fatalf("list applications: %v", err)
	}
	for _, app := range apps {
		if app.Name == name {
			t.Fatalf("the refused application was stored: %#v", app)
		}
	}
	created, err := store.CreateApplication(admin.In(ctx), control.Application{Name: name, Environments: []control.Environment{{Name: "qa", Kind: "test"}}})
	if err != nil || len(created.Environments) != 1 {
		t.Fatalf("the name must be free after the refusal, got %#v (%v)", created, err)
	}
}

// TestPostgresStoreUpdatesApplicationsAndEnvironments checks renaming and
// re-describing an application, and renaming, re-kinding and deleting its
// environments, with the shared conflicts: names are unique among live
// applications and, per application, among its environments; an environment
// with agents is not deleted.
func TestPostgresStoreUpdatesApplicationsAndEnvironments(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	suffix := control.NewID("upd")
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Update " + suffix, Environments: []control.Environment{
		{Name: "production", Kind: "production"}, {Name: "qa", Kind: "test"},
	}})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	other, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Update other " + suffix})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}

	name, description := "Renamed "+suffix, "Now described"
	updated, err := editApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Name: &name, Description: &description})
	if err != nil {
		t.Fatalf("update application: %v", err)
	}
	if updated.Name != name || updated.Description != description || len(updated.Environments) != 2 || updated.Secret != "" {
		t.Fatalf("unexpected updated application %#v", updated)
	}
	onlyDescription := "Only this"
	updated, err = editApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Description: &onlyDescription})
	if err != nil || updated.Name != name || updated.Description != onlyDescription {
		t.Fatalf("a patch changes only the members it names, got %#v (%v)", updated, err)
	}
	if updated, err = editApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Name: &name}); err != nil || updated.Name != name {
		t.Fatalf("renaming to the same name is not a conflict, got %#v (%v)", updated, err)
	}
	taken := other.Name
	_, err = editApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Name: &taken})
	requireConflict(t, "rename to a taken application name", err, control.ErrApplicationNameTaken)
	if _, err := editApplication(admin.In(ctx), store, "app_missing", control.ApplicationPatch{Name: &name}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("unknown application: expected ErrNotFound, got %v", err)
	}

	production, qa := updated.Environments[0], updated.Environments[1]
	if production.Name != "production" {
		production, qa = qa, production
	}
	rename := "production"
	_, err = editEnvironment(admin.In(ctx), store, app.ID, qa.ID, control.EnvironmentPatch{Name: &rename})
	requireConflict(t, "rename to a taken environment name", err, control.ErrEnvironmentNameTaken)
	staging, kind, custom := "staging", "staging", "custom"
	env, err := editEnvironment(admin.In(ctx), store, app.ID, qa.ID, control.EnvironmentPatch{Name: &staging, Kind: &kind})
	if err != nil || env.Name != "staging" || env.Kind != "staging" || env.ID != qa.ID || env.ApplicationID != app.ID {
		t.Fatalf("update environment: %#v (%v)", env, err)
	}
	if env, err = editEnvironment(admin.In(ctx), store, app.ID, qa.ID, control.EnvironmentPatch{Kind: &custom}); err != nil || env.Kind != "other" {
		t.Fatalf("a kind outside the enum reads as other, got %#v (%v)", env, err)
	}
	if _, err := editEnvironment(admin.In(ctx), store, other.ID, qa.ID, control.EnvironmentPatch{Name: &staging}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("an environment of another application: expected ErrNotFound, got %v", err)
	}
	if _, err := store.CreateEnvironment(admin.In(ctx), other.ID, control.Environment{Name: "production", Kind: "production"}); err != nil {
		t.Fatalf("an environment name is scoped to its application: %v", err)
	}

	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: production.ID, Hostname: "kept-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	err = store.DeleteEnvironment(admin.In(ctx), app.ID, production.ID)
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || !errors.Is(err, control.ErrConflict) || conflict != control.ErrEnvironmentInUse(1) || conflict.Field != "" {
		t.Fatalf("an environment with agents: expected the in-use conflict naming 1 agent, got %#v", err)
	}
	if _, err := store.DeleteAgents(admin.In(ctx), []string{agent.ID}); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	if err := store.DeleteEnvironment(admin.In(ctx), other.ID, production.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("an environment of another application: expected ErrNotFound, got %v", err)
	}
	if err := store.DeleteEnvironment(admin.In(ctx), app.ID, production.ID); err != nil {
		t.Fatalf("delete environment: %v", err)
	}
	if err := store.DeleteEnvironment(admin.In(ctx), app.ID, production.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting twice: expected ErrNotFound, got %v", err)
	}
	if _, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "production", Kind: "production"}); err != nil {
		t.Fatalf("a deleted environment's name is free again: %v", err)
	}
	owners, err := store.ResourceOwners(ctx, control.ResourceEnvironment, []string{production.ID})
	if err != nil || len(owners) != 0 {
		t.Fatalf("a deleted environment must not resolve, got %v (%v)", owners, err)
	}
}

// TestPostgresStoreRotatesSecretsByVersion checks that a rotation names the
// version it read: the old secret stops working at once, the new one is shown
// once, a stale version is the conflict on /expected_secret_version, and of
// several rotations racing on one version exactly one wins.
func TestPostgresStoreRotatesSecretsByVersion(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{
		Name:         "Rotate " + control.NewID("app"),
		Environments: []control.Environment{{Name: "production", Kind: "production"}},
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	envID := app.Environments[0].ID

	rotated, err := store.RotateApplicationSecret(admin.In(ctx), app.ID, 1)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if preview, _ := control.SecretPreview(rotated.Secret); rotated.Version != 2 || rotated.Secret == "" || rotated.Secret == app.Secret || rotated.Preview != preview || preview == "" {
		t.Fatalf("unexpected rotation %#v", rotated)
	}
	if _, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: envID, Hostname: "old-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the old secret must stop working, got %v", err)
	}
	if _, err := storetest.RegisterAgent(ctx, store, app.ID, rotated.Secret, control.Agent{EnvironmentID: envID, Hostname: "new-1", Version: "1.0.0"}); err != nil {
		t.Fatalf("the new secret must work: %v", err)
	}
	read, err := store.GetApplication(ctx, app.ID)
	if err != nil || read.SecretVersion != 2 || read.SecretPreview != rotated.Preview || read.Secret != "" {
		t.Fatalf("a read shows the new version and preview, never the secret, got %#v (%v)", read, err)
	}

	// Versions are not bounded by the database's int range.
	for _, stale := range []int64{1, 3, 2147483648, 1 << 40} {
		_, err = store.RotateApplicationSecret(admin.In(ctx), app.ID, stale)
		requireConflict(t, "stale rotation", err, control.ErrSecretVersionStale)
	}
	if _, err := store.RotateApplicationSecret(admin.In(ctx), "app_missing", 1); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("unknown application: expected ErrNotFound, got %v", err)
	}

	const racers = 8
	type outcome struct {
		secret control.ApplicationSecret
		err    error
	}
	results := make(chan outcome, racers)
	// All racers are in place before any rotates, so they overlap as far as
	// the store lets them.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			secret, err := store.RotateApplicationSecret(admin.In(ctx), app.ID, 2)
			results <- outcome{secret, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var winners []control.ApplicationSecret
	for result := range results {
		switch {
		case result.err == nil:
			winners = append(winners, result.secret)
		case errors.Is(result.err, control.ErrConflict):
			requireConflict(t, "losing rotation", result.err, control.ErrSecretVersionStale)
		default:
			t.Fatalf("unexpected rotation error %v", result.err)
		}
	}
	if len(winners) != 1 {
		t.Fatalf("exactly one of %d rotations on the same version must win, %d did", racers, len(winners))
	}
	winner := winners[0]
	if read, _ := store.GetApplication(ctx, app.ID); read.SecretVersion != 3 || winner.Version != 3 || read.SecretPreview != winner.Preview {
		t.Fatalf("the version must advance once to the winner's, got %#v for the winner %#v", read, winner)
	}
	if _, err := storetest.RegisterAgent(ctx, store, app.ID, winner.Secret, control.Agent{EnvironmentID: envID, Hostname: "winner-1", Version: "1.0.0"}); err != nil {
		t.Fatalf("the winner's secret must be the stored one: %v", err)
	}
	if _, err := storetest.RegisterAgent(ctx, store, app.ID, rotated.Secret, control.Agent{EnvironmentID: envID, Hostname: "previous-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the secret the race replaced must stop working, got %v", err)
	}
}

// TestPostgresStoreHidesDeletedApplicationDependents checks that nothing serves
// a deleted application's environments, agents or settings and that every write
// aimed at them is not found, while its name is free for a new application that
// starts empty.
func TestPostgresStoreHidesDeletedApplicationDependents(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	name := "Gone " + control.NewID("app")
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: name, Environments: []control.Environment{{Name: "production", Kind: "production"}}})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	survivor, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Survivor " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	env := app.Environments[0]
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "gone-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if _, err := store.ScopeSettings(ctx, control.SettingsScope{ApplicationID: app.ID, EnvironmentID: env.ID}); err != nil {
		t.Fatalf("settings of a live application: %v", err)
	}
	if _, err := store.GetAgentPolicy(ctx, agent.ID); err != nil {
		t.Fatalf("policy of a live application's agent: %v", err)
	}
	reporting := storetest.AsAgentOf(t, store, app)
	if err := store.DeleteApplication(admin.In(ctx), app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}

	if _, ok := listedApplication(t, store, tenancy.All(), app.ID); ok {
		t.Fatal("a deleted application was listed")
	}
	notFound := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("%s: expected ErrNotFound, got %v", what, err)
		}
	}
	_, err = store.GetApplication(ctx, app.ID)
	notFound("get application", err)
	label := "x"
	_, err = editApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Description: &label})
	notFound("update application", err)
	_, err = store.RotateApplicationSecret(admin.In(ctx), app.ID, 1)
	notFound("rotate secret", err)
	notFound("delete application again", store.DeleteApplication(admin.In(ctx), app.ID))
	_, err = store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "late", Kind: "test"})
	notFound("create environment", err)
	_, err = editEnvironment(admin.In(ctx), store, app.ID, env.ID, control.EnvironmentPatch{Name: &label})
	notFound("update environment", err)
	notFound("delete environment", store.DeleteEnvironment(admin.In(ctx), app.ID, env.ID))
	_, err = store.ScopeSettings(ctx, control.SettingsScope{ApplicationID: app.ID})
	notFound("application settings", err)
	_, err = store.ScopeSettings(ctx, control.SettingsScope{ApplicationID: app.ID, EnvironmentID: env.ID})
	notFound("environment settings", err)
	_, err = store.ResolveApplicationConfig(ctx, app.ID, env.ID)
	notFound("resolved config", err)
	_, err = store.GetAgentPolicy(ctx, agent.ID)
	notFound("agent policy", err)
	_, err = store.UpdateAgent(admin.In(ctx), agent.ID, control.AgentPatch{Alias: new("alias")})
	notFound("agent alias", err)
	_, err = store.UpdateAgent(admin.In(ctx), agent.ID, control.AgentPatch{Ignored: new(true)})
	notFound("agent ignore", err)
	if report, err := store.DeleteAgents(admin.In(ctx), []string{agent.ID}); err != nil || report.Count != 0 || len(report.IDs) != 0 {
		t.Fatalf("a batch delete deletes no agent of a deleted application: %#v, %v", report, err)
	}
	if _, err := store.HeartbeatAgent(reporting, agent.ID, "online"); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("heartbeat with the credential of a deleted application: expected ErrUnauthorized, got %v", err)
	}
	if _, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering into a deleted application: expected ErrUnauthorized, got %v", err)
	}
	if _, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, env.ID, agent.ID); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a deleted application's agent: expected ErrUnauthorized, got %v", err)
	}
	// A live application's credentials do not reach a deleted application's
	// agent: it answers as an id that never existed does.
	if _, err := store.AuthorizeAgent(ctx, survivor.ID, survivor.Secret, "", agent.ID); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("a deleted application's agent under another application's credentials: expected ErrAgentNotFound, got %v", err)
	}
	if _, err := store.AuthorizeAgent(ctx, survivor.ID, survivor.Secret, "", "agt_missing"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("an agent that never existed: expected ErrAgentNotFound, got %v", err)
	}
	for _, kind := range []control.ResourceKind{control.ResourceEnvironment, control.ResourceAgent} {
		owners, err := store.ResourceOwners(ctx, kind, []string{env.ID, agent.ID})
		if err != nil || len(owners) != 0 {
			t.Fatalf("%s owners of a deleted application: %v (%v)", kind, owners, err)
		}
	}
	for _, query := range []control.AgentQuery{{ApplicationID: app.ID, Scope: tenancy.All()}, {EnvironmentID: env.ID, Scope: tenancy.All()}, {Scope: tenancy.Only(app.ID)}} {
		agents, err := store.ListAgents(ctx, query)
		if err != nil || agents.Total != 0 || len(agents.Items) != 0 {
			t.Fatalf("a deleted application has no agents for %#v, got %#v (%v)", query, agents, err)
		}
	}
	all, err := store.ListAgents(ctx, control.AgentQuery{IncludeIgnored: true, Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	if slices.ContainsFunc(all.Items, func(listed control.AgentView) bool { return listed.ID == agent.ID }) {
		t.Fatal("a deleted application's agent was listed")
	}

	reborn, err := store.CreateApplication(admin.In(ctx), control.Application{Name: name})
	if err != nil {
		t.Fatalf("a deleted application's name must be reusable: %v", err)
	}
	read, err := store.GetApplication(ctx, reborn.ID)
	if err != nil || len(read.Environments) != 0 || read.Fleet.Total != 0 {
		t.Fatalf("a new application must not inherit its predecessor's environments or agents, got %#v (%v)", read, err)
	}
}

// TestPostgresStoreSerializesRegistrationWithEnvironmentDeletion checks that
// registrations and the deletion of their environment end as a serial order of
// them would. Three registrations into an environment without agents have
// exactly two outcomes: the deletion goes first and succeeds, every
// registration finds the environment gone and no agent exists; or the deletion
// goes after at least one registration, is refused naming the agents it saw (1
// to 3), the environment stays, and every registration succeeded and left its
// agent. The two serial orders run with explicit sequencing, then the same
// checks hold while all of them race.
func TestPostgresStoreSerializesRegistrationWithEnvironmentDeletion(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Race " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	const registrations = 3
	type registration struct {
		agent control.Agent
		err   error
	}
	newEnvironment := func(t *testing.T, label string) control.Environment {
		env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: label, Kind: "test"})
		if err != nil {
			t.Fatalf("%s: create environment: %v", label, err)
		}
		return env
	}
	// Goroutines that wait for start, so they begin together once it closes.
	registerAll := func(env control.Environment, start <-chan struct{}, wg *sync.WaitGroup) []registration {
		results := make([]registration, registrations)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "racer", Version: "1.0.0"})
				results[i] = registration{agent, err}
			}()
		}
		return results
	}
	environmentExists := func(t *testing.T, env control.Environment) bool {
		read, err := store.GetApplication(ctx, app.ID)
		if err != nil {
			t.Fatalf("get application: %v", err)
		}
		return slices.ContainsFunc(read.Environments, func(listed control.Environment) bool { return listed.ID == env.ID })
	}
	// check holds every outcome to the two serial ones and returns the
	// number of agents a refusal named (0 when the deletion succeeded).
	check := func(t *testing.T, what string, env control.Environment, results []registration, deleteErr error) int {
		t.Helper()
		var registered []string
		gone := 0
		for _, result := range results {
			switch {
			case result.err == nil:
				registered = append(registered, result.agent.ID)
			case errors.Is(result.err, control.ErrNotFound):
				gone++
			default:
				t.Fatalf("%s: a registration must succeed or find the environment gone, got %v", what, result.err)
			}
		}
		agents, err := store.ListAgents(ctx, control.AgentQuery{EnvironmentID: env.ID, Scope: tenancy.All()})
		if err != nil {
			t.Fatalf("%s: list agents: %v", what, err)
		}
		stored := make([]string, 0, len(agents.Items))
		for _, agent := range agents.Items {
			stored = append(stored, agent.ID)
		}
		slices.Sort(registered)
		slices.Sort(stored)
		switch {
		case deleteErr == nil:
			if gone != registrations || len(stored) != 0 || environmentExists(t, env) {
				t.Fatalf("%s: the deletion succeeded, so every registration must find the environment gone and none may remain; %d found it gone, agents %v remain, environment exists: %v",
					what, gone, stored, environmentExists(t, env))
			}
			return 0
		case errors.Is(deleteErr, control.ErrConflict):
			if gone != 0 || !slices.Equal(registered, stored) || len(registered) != registrations || !environmentExists(t, env) {
				t.Fatalf("%s: the deletion was refused, so the environment stays and all %d registrations succeed; %d found it gone, registrations %v succeeded, the environment holds %v, exists: %v",
					what, registrations, gone, registered, stored, environmentExists(t, env))
			}
			for n := 1; n <= registrations; n++ {
				if deleteErr == control.ErrEnvironmentInUse(n) {
					return n
				}
			}
			t.Fatalf("%s: the refusal %#v names a count no serial order reaches", what, deleteErr)
		default:
			t.Fatalf("%s: unexpected deletion error %v", what, deleteErr)
		}
		return 0
	}

	t.Run("deletion first", func(t *testing.T) {
		env := newEnvironment(t, "deletion-first")
		deleteErr := store.DeleteEnvironment(admin.In(ctx), app.ID, env.ID)
		start := make(chan struct{})
		var wg sync.WaitGroup
		results := registerAll(env, start, &wg)
		close(start)
		wg.Wait()
		if deleteErr != nil {
			t.Fatalf("an environment without agents must be deleted, got %v", deleteErr)
		}
		check(t, "deletion first", env, results, deleteErr)
	})
	t.Run("registrations first", func(t *testing.T) {
		env := newEnvironment(t, "registrations-first")
		start := make(chan struct{})
		var wg sync.WaitGroup
		results := registerAll(env, start, &wg)
		close(start)
		wg.Wait()
		deleteErr := store.DeleteEnvironment(admin.In(ctx), app.ID, env.ID)
		if named := check(t, "registrations first", env, results, deleteErr); named != registrations {
			t.Fatalf("the deletion after %d registrations must be refused naming %d agents, got %v", registrations, registrations, deleteErr)
		}
	})
	t.Run("all at once", func(t *testing.T) {
		outcomes := map[int]int{}
		for round := range 16 {
			env := newEnvironment(t, fmt.Sprintf("together-%d", round))
			start := make(chan struct{})
			var wg sync.WaitGroup
			var deleteErr error
			deleteEnvironment := func() {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					deleteErr = store.DeleteEnvironment(admin.In(ctx), app.ID, env.ID)
				}()
			}
			if round%2 == 0 {
				deleteEnvironment()
			}
			results := registerAll(env, start, &wg)
			if round%2 == 1 {
				deleteEnvironment()
			}
			close(start)
			wg.Wait()
			outcomes[check(t, fmt.Sprintf("round %d", round), env, results, deleteErr)]++
		}
		t.Logf("deletion outcomes by agents named (0 = succeeded): %v", outcomes)
	})
}

// TestPostgresStoreKeepsADeletedApplicationsInventoryUntilCleanup checks that a
// deleted application's dependencies and baseline findings are not served by
// any read (list, summary, export), in the application's own or in an
// unrestricted one, but stay until a cleanup removes them, which counts them.
// It cleans up unrestricted, so the store must belong to this test alone.
func TestPostgresStoreKeepsADeletedApplicationsInventoryUntilCleanup(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Inventory " + control.NewID("app"), Environments: []control.Environment{{Name: "production", Kind: "production"}}})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env := app.Environments[0]
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "inventory-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	reporting := storetest.AsAgentOf(t, store, app)
	if _, err := store.IngestDependency(reporting, control.Dependency{ApplicationID: app.ID, AgentID: agent.ID, Name: "log4j-core", Version: "2.14.0", Ecosystem: "maven"}); err != nil {
		t.Fatalf("ingest dependency: %v", err)
	}
	if _, err := store.IngestBaselineFinding(reporting, control.BaselineFinding{
		ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID,
		CheckID: "jvm.debug", Title: "Debug port open", Severity: "high", Status: "failed", Resource: "jvm",
	}); err != nil {
		t.Fatalf("ingest baseline finding: %v", err)
	}
	served := func() (dependencies int, summarized int, exported int, findings int) {
		t.Helper()
		for _, applicationID := range []string{"", app.ID} {
			listed, err := store.ListDependencies(admin.In(ctx), control.DependencyQuery{ApplicationID: applicationID})
			if err != nil || listed.Total != len(listed.Items) {
				t.Fatalf("list dependencies: total %d with %d items (%v)", listed.Total, len(listed.Items), err)
			}
			dependencies += len(listed.Items)
			summary, err := store.DependencySummary(admin.In(ctx), control.DependencyQuery{ApplicationID: applicationID})
			if err != nil {
				t.Fatalf("dependency summary: %v", err)
			}
			summarized += summary.DependencyCount
			if err := store.StreamDependencies(admin.In(ctx), control.DependencyQuery{ApplicationID: applicationID}, func(control.Dependency) error {
				exported++
				return nil
			}); err != nil {
				t.Fatalf("export dependencies: %v", err)
			}
			baselines, err := store.ListBaselineFindings(admin.In(ctx), control.BaselineFindingQuery{ApplicationID: applicationID})
			if err != nil || baselines.Total != len(baselines.Items) {
				t.Fatalf("list baseline findings: total %d with %d items (%v)", baselines.Total, len(baselines.Items), err)
			}
			findings += len(baselines.Items)
		}
		return dependencies, summarized, exported, findings
	}
	if dependencies, summarized, exported, findings := served(); dependencies != 2 || summarized != 2 || exported != 2 || findings != 2 {
		t.Fatalf("a live application's inventory must be served, got %d dependencies, %d summarized, %d exported, %d findings", dependencies, summarized, exported, findings)
	}

	if err := store.DeleteApplication(admin.In(ctx), app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	if dependencies, summarized, exported, findings := served(); dependencies != 0 || summarized != 0 || exported != 0 || findings != 0 {
		t.Fatalf("a deleted application's inventory must not be served, got %d dependencies, %d summarized, %d exported, %d findings", dependencies, summarized, exported, findings)
	}

	cleanup := control.MaintenanceCleanupRequest{
		Before:                  time.Now().Add(time.Hour),
		DryRun:                  true,
		IncludeDependencies:     true,
		IncludeBaselineFindings: true,
	}
	report, err := store.MaintenanceCleanup(admin.In(ctx), cleanup)
	if err != nil {
		t.Fatalf("cleanup preview: %v", err)
	}
	if report.Counts["dependencies"] != 1 || report.Counts["baseline_findings"] != 1 {
		t.Fatalf("the inventory must stay until a cleanup removes it, the preview counts %v", report.Counts)
	}
	cleanup.DryRun, cleanup.Confirmation = false, "CLEAR_OPERATIONAL_DATA"
	if _, err := store.MaintenanceCleanup(admin.In(ctx), cleanup); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	cleanup.DryRun = true
	if report, err = store.MaintenanceCleanup(admin.In(ctx), cleanup); err != nil || report.Counts["dependencies"] != 0 || report.Counts["baseline_findings"] != 0 {
		t.Fatalf("a cleanup must remove the inventory, the next preview counts %v (%v)", report.Counts, err)
	}
}

// editApplication updates the application as the caller of ctx.
func editApplication(ctx context.Context, store control.Store, appID string, patch control.ApplicationPatch) (control.Application, error) {
	if app, err := store.GetApplication(ctx, appID); err == nil {
		patch.ExpectedRevision = app.Revision
	}
	return store.UpdateApplication(ctx, appID, patch)
}

// editEnvironment updates the environment as the caller of ctx.
func editEnvironment(ctx context.Context, store control.Store, appID string, envID string, patch control.EnvironmentPatch) (control.Environment, error) {
	if app, err := store.GetApplication(ctx, appID); err == nil {
		for _, env := range app.Environments {
			if env.ID == envID {
				patch.ExpectedRevision = env.Revision
			}
		}
	}
	return store.UpdateEnvironment(ctx, appID, envID, patch)
}
