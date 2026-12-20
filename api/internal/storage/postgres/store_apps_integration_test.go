package postgres

import (
	"errors"
	"fmt"
	"testing"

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
		updated, err := storetest.EditEnvironment(admin.In(ctx), store, app.ID, env.ID, control.EnvironmentPatch{Name: &rename})
		if err != nil || updated.Kind != "other" {
			t.Fatalf("stored kind %q must read as other after an update, got %#v (%v)", stored, updated, err)
		}
		rename = "production"
		if _, err := storetest.EditEnvironment(admin.In(ctx), store, app.ID, env.ID, control.EnvironmentPatch{Name: &rename}); err != nil {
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
	if _, err := storetest.EditApplication(admin.In(ctx), store, app.ID, control.ApplicationPatch{Name: &taken}); !errors.Is(err, control.ErrConflict) {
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
