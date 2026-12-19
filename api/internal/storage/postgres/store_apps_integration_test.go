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

// heldLock is an open transaction holding a lock the test took, with the
// backend id other sessions' waits are attributed to.
type heldLock struct {
	tx  *sql.Tx
	pid int
}

func beginLocked(t *testing.T, store *Store, lock string, args ...any) heldLock {
	t.Helper()
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	held := heldLock{tx: tx}
	if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&held.pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), lock, args...); err != nil {
		t.Fatalf("take lock: %v", err)
	}
	return held
}

// requireBlocked waits until Postgres itself reports a session queued behind
// the held lock, so a goroutine that merely has not run yet cannot pass for a
// blocked transaction, and then checks that the work has not finished.
func requireBlocked(t *testing.T, store *Store, what string, holder heldLock, done chan error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := store.db.QueryRowContext(t.Context(), `
			SELECT COUNT(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid))
		`, holder.pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("%s must wait for the lock, but finished with %v", what, err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never waited for the lock", what)
		}
	}
	select {
	case err := <-done:
		t.Fatalf("%s must wait for the lock, but finished with %v", what, err)
	default:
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

// requireApplicationRowFree fails when another transaction could not lock the
// application row at once: the work waiting on the organization row must not
// have taken it yet.
func requireApplicationRowFree(t *testing.T, store *Store, appID string) {
	t.Helper()
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(), `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE NOWAIT`, appID); err != nil {
		t.Fatalf("the application row must stay free while the organization row is awaited: %v", err)
	}
}

func TestPostgresRegistrationWaitsForAnEnvironmentDeletionInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	// What DeleteEnvironment holds from its first application statement to its commit.
	holder := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, app.ID)
	registration := pending(func() error {
		_, err := store.RegisterAgent(t.Context(), app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"})
		return err
	})
	requireBlocked(t, store, "registration", holder, registration)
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

func TestPostgresEnvironmentDeletionWaitsForARegistrationInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	// What RegisterAgent holds from its first statement to its commit.
	holder := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app.ID)
	if _, err := holder.tx.ExecContext(t.Context(), `
		INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
		VALUES ($1, $2, $3, 'racer', 'java', '1.0.0', 'online', now())`, control.NewID("agt"), app.ID, env.ID); err != nil {
		t.Fatal(err)
	}
	deletion := pending(func() error { return store.DeleteEnvironment(t.Context(), adminID, app.ID, env.ID) })
	requireBlocked(t, store, "environment deletion", holder, deletion)
	if err := holder.tx.Commit(); err != nil {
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

// Every writer that affects policy assignment scope takes the organization
// row, then the application row, then the environment: anything holding the
// organization row (an assignment, an administrator change) goes first, and
// the work queued behind it has not yet taken the application row.
func TestPostgresApplicationDeletionLocksTheOrganizationBeforeTheApplication(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, _ := newApplicationWithEnvironment(t, store, adminID)

	org := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID)
	deletion := pending(func() error { return store.DeleteApplication(t.Context(), adminID, app.ID) })
	requireBlocked(t, store, "application deletion", org, deletion)
	requireApplicationRowFree(t, store, app.ID)
	if err := org.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "application deletion", deletion); err != nil {
		t.Fatalf("delete application: %v", err)
	}
}

func TestPostgresEnvironmentDeletionLocksTheOrganizationBeforeTheApplication(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)

	org := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID)
	deletion := pending(func() error { return store.DeleteEnvironment(t.Context(), adminID, app.ID, env.ID) })
	requireBlocked(t, store, "environment deletion", org, deletion)
	requireApplicationRowFree(t, store, app.ID)
	if err := org.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "environment deletion", deletion); err != nil {
		t.Fatalf("delete environment: %v", err)
	}
	read, err := store.GetApplication(t.Context(), app.ID)
	if err != nil || len(read.Environments) != 0 {
		t.Fatalf("the environment must be gone, got %#v (%v)", read.Environments, err)
	}
}

func TestPostgresApplicationDeletionWaitsForARegistrationInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	registration := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app.ID)
	deletion := pending(func() error { return store.DeleteApplication(t.Context(), adminID, app.ID) })
	requireBlocked(t, store, "application deletion behind a registration", registration, deletion)
	if err := registration.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "application deletion", deletion); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	if _, err := store.RegisterAgent(t.Context(), app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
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
}

// An application read shows one moment: the fleet counts and the
// environments come from the same snapshot even when the agent and the
// environment are deleted while the read is between its statements.
func TestPostgresApplicationReadsShowOneSnapshot(t *testing.T) {
	store, adminID := openScratchStore(t)
	ctx := t.Context()
	app, env := newApplicationWithEnvironment(t, store, adminID)
	if _, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "snap-1", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func() (control.Application, error){
		"get": func() (control.Application, error) { return store.GetApplication(ctx, app.ID) },
		"list": func() (control.Application, error) {
			apps, err := store.ListApplications(ctx, nil)
			for _, listed := range apps {
				if listed.ID == app.ID {
					return listed, err
				}
			}
			return control.Application{}, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			// Holding the environments table parks the read after the statement
			// that counts the fleet; what the holder commits lands in between.
			holder := beginLocked(t, store, `LOCK TABLE environments IN ACCESS EXCLUSIVE MODE`)
			var got control.Application
			done := pending(func() (err error) {
				got, err = read()
				return err
			})
			requireBlocked(t, store, "application read", holder, done)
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
			env, err = store.CreateEnvironment(ctx, adminID, app.ID, control.Environment{Name: "production", Kind: "production"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "snap-2", Version: "1.0.0"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The store serves its own organization only: an application, environment or
// agent of another organization sharing the database is neither listed nor
// authorized, nor reachable by a write.
func TestPostgresStoreStaysInsideItsOrganization(t *testing.T) {
	store, adminID := openScratchStore(t)
	ctx := t.Context()
	app, env := newApplicationWithEnvironment(t, store, adminID)
	own, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "own-1", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	foreignSecret := control.NewSecret()
	for _, statement := range []string{
		`INSERT INTO organizations (id, name) VALUES ('org_other', 'Other')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_other', 'org_other', 'Foreign', '` + hashSecret(foreignSecret) + `', 'x')`,
		`INSERT INTO environments (id, application_id, name, kind) VALUES ('env_other', 'app_other', 'production', 'production')`,
		`INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
			VALUES ('agt_other', 'app_other', 'env_other', 'foreign-1', 'java', '1.0.0', 'online', now())`,
	} {
		if _, err := store.db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}

	agents, err := store.ListAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].ID != own.ID {
		t.Fatalf("an unrestricted list must hold this organization's agent only, got %#v (%v)", agents, err)
	}
	if err := store.AuthorizeAgent(ctx, "app_other", foreignSecret, "env_other", "agt_other"); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("authorizing another organization's agent: expected ErrUnauthorized, got %v", err)
	}
	if _, err := store.RegisterAgent(ctx, "app_other", foreignSecret, control.Agent{EnvironmentID: "env_other", Hostname: "x", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering into another organization's application: expected ErrUnauthorized, got %v", err)
	}
	// This organization's credentials with another organization's agent id
	// answer exactly as they do for an id that does not exist.
	missing := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", "agt_missing")
	for _, environmentID := range []string{"", env.ID} {
		if foreign := store.AuthorizeAgent(ctx, app.ID, app.Secret, environmentID, "agt_other"); !errors.Is(foreign, control.ErrAgentNotFound) || foreign != missing {
			t.Fatalf("another organization's agent id (environment %q): expected %v as for a missing id, got %v", environmentID, missing, foreign)
		}
	}
	if _, err := store.HeartbeatAgent(ctx, "agt_other", "online"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("heartbeat of another organization's agent: expected ErrAgentNotFound, got %v", err)
	}
	if _, err := store.UpdateAgentAlias(ctx, adminID, "agt_other", "alias"); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("alias of another organization's agent: expected ErrNotFound, got %v", err)
	}
	if _, err := store.SetAgentIgnored(ctx, adminID, "agt_other", true); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("ignoring another organization's agent: expected ErrNotFound, got %v", err)
	}
	if _, err := store.DeleteAgents(ctx, adminID, []string{"agt_other"}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting another organization's agent: expected ErrNotFound, got %v", err)
	}
	if _, err := store.GetAgentPolicy(ctx, "agt_other"); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("policy of another organization's agent: expected ErrNotFound, got %v", err)
	}
}
