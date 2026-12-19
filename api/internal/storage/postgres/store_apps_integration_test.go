package postgres

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func newApplicationWithEnvironment(t *testing.T, store *Store, adminID string) (control.Application, control.Environment) {
	t.Helper()
	app, err := store.CreateApplication(t.Context(), adminID, control.Application{
		Name:         "Locks " + control.NewID("app"),
		Environments: []control.Environment{{Name: "production", Kind: "production"}},
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	return app, app.Environments[0]
}

// pending starts work that is expected to wait on a row lock and reports its
// outcome on the returned channel.
func pending(work func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- work() }()
	return done
}

func requireBlocked(t *testing.T, what string, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("%s must wait for the row lock, but finished with %v", what, err)
	case <-time.After(300 * time.Millisecond):
	}
}

func requireFinished(t *testing.T, what string, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never finished after the lock was released", what)
		return nil
	}
}

func beginLocked(t *testing.T, store *Store, lock string, args ...any) *sql.Tx {
	t.Helper()
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(t.Context(), lock, args...); err != nil {
		t.Fatalf("take lock: %v", err)
	}
	return tx
}

func TestPostgresRegistrationWaitsForAnEnvironmentDeletionInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	// What DeleteEnvironment holds from its first statement to its commit.
	tx := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, app.ID)
	registration := pending(func() error {
		_, err := store.RegisterAgent(t.Context(), app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"})
		return err
	})
	requireBlocked(t, "registration", registration)
	if _, err := tx.ExecContext(t.Context(), `DELETE FROM environments WHERE id = $1`, env.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "registration", registration); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("registering into a deleted environment: expected ErrNotFound, got %v", err)
	}
}

func TestPostgresEnvironmentDeletionWaitsForARegistrationInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	// What RegisterAgent holds from its first statement to its commit.
	tx := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app.ID)
	if _, err := tx.ExecContext(t.Context(), `
		INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
		VALUES ($1, $2, $3, 'racer', 'java', '1.0.0', 'online', now())`, control.NewID("agt"), app.ID, env.ID); err != nil {
		t.Fatal(err)
	}
	deletion := pending(func() error { return store.DeleteEnvironment(t.Context(), adminID, app.ID, env.ID) })
	requireBlocked(t, "environment deletion", deletion)
	if err := tx.Commit(); err != nil {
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

func TestPostgresApplicationDeletionLocksTheOrganizationThenTheApplication(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)

	// Anything holding the organization row (an administrator change) goes first.
	org := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID)
	deletion := pending(func() error { return store.DeleteApplication(t.Context(), adminID, app.ID) })
	requireBlocked(t, "application deletion", deletion)
	if err := org.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "application deletion", deletion); err != nil {
		t.Fatalf("delete application: %v", err)
	}

	// A registration in flight holds the application row; the deletion queues behind it.
	app2, env2 := newApplicationWithEnvironment(t, store, adminID)
	registration := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app2.ID)
	deletion = pending(func() error { return store.DeleteApplication(t.Context(), adminID, app2.ID) })
	requireBlocked(t, "application deletion behind a registration", deletion)
	if err := registration.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "application deletion", deletion); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	if _, err := store.RegisterAgent(t.Context(), app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering into a deleted application: expected ErrUnauthorized, got %v", err)
	}
	if _, err := store.RegisterAgent(t.Context(), app2.ID, app2.Secret, control.Agent{EnvironmentID: env2.ID, Hostname: "late-2", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering into a deleted application: expected ErrUnauthorized, got %v", err)
	}
}

func TestPostgresStoredEnvironmentKindsOutsideTheEnumReadAsOther(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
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
		updated, err := store.UpdateEnvironment(ctx, adminID, app.ID, env.ID, control.EnvironmentPatch{Name: &rename})
		if err != nil || updated.Kind != "other" {
			t.Fatalf("stored kind %q must read as other after an update, got %#v (%v)", stored, updated, err)
		}
		rename = "production"
		if _, err := store.UpdateEnvironment(ctx, adminID, app.ID, env.ID, control.EnvironmentPatch{Name: &rename}); err != nil {
			t.Fatal(err)
		}
	}
}

// A write that violates an integrity constraint answers a domain error, never
// the driver's.
func TestPostgresApplicationWritesMapConstraintViolations(t *testing.T) {
	store, adminID := openSeededStore(t)
	ctx := t.Context()
	name := "Orphan " + control.NewID("app")
	_, err := store.CreateApplication(ctx, "usr_deleted", control.Application{Name: name, Environments: []control.Environment{{Name: "production", Kind: "production"}}})
	if !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("an actor that no longer exists: expected ErrInvalid, got %v", err)
	}
	if _, err := store.CreateApplication(ctx, adminID, control.Application{Name: name}); err != nil {
		t.Fatalf("the refused creation must leave nothing behind: %v", err)
	}
	app, env := newApplicationWithEnvironment(t, store, adminID)
	if _, err := store.CreateEnvironment(ctx, adminID, app.ID, control.Environment{Name: env.Name, Kind: "test"}); !errors.Is(err, control.ErrConflict) {
		t.Fatalf("duplicate environment: expected ErrConflict, got %v", err)
	}
	taken := name
	if _, err := store.UpdateApplication(ctx, adminID, app.ID, control.ApplicationPatch{Name: &taken}); !errors.Is(err, control.ErrConflict) {
		t.Fatalf("duplicate application name: expected ErrConflict, got %v", err)
	}
	if _, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Dup envs " + control.NewID("app"), Environments: []control.Environment{
		{Name: "a", Kind: "test"}, {Name: "a", Kind: "test"},
	}}); !errors.Is(err, control.ErrConflict) {
		t.Fatalf("duplicate initial environments: expected ErrConflict, got %v", err)
	}
}
