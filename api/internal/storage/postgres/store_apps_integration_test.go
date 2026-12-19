package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime"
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

// worker is the store on a connection of its own, so that a wait Postgres
// reports can be attributed to the work this store runs and to nothing else.
type worker struct {
	*Store
	pid int
}

func newWorker(t *testing.T, store *Store) worker {
	t.Helper()
	dsn, ok := connectionStrings.Load(store.db)
	if !ok {
		t.Fatal("the store was not opened by an integration helper")
	}
	db, err := sql.Open("pgx", dsn.(string))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	own := *store
	own.db = db
	w := worker{Store: &own}
	if err := db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&w.pid); err != nil {
		t.Fatal(err)
	}
	return w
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

// requireBlocked waits until Postgres itself reports the worker's own backend
// queued behind the held lock, so neither a goroutine that has not run yet nor
// another session waiting on the same holder can pass for it, and then checks
// that the work has not finished. Row-lock waiters queue behind each other, so
// the worker counts as blocked by the holder when the holder is anywhere in its
// chain of blockers. Its monitoring queries are bounded, so a stalled one fails
// the test instead of hanging it.
func requireBlocked(t *testing.T, store *Store, what string, holder heldLock, w worker, done chan error) {
	t.Helper()
	requireBlockedWithin(t, 10*time.Second, store, what, holder, w, done)
}

func requireBlockedWithin(t testing.TB, within time.Duration, store *Store, what string, holder heldLock, w worker, done chan error) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		var waiting bool
		err := store.db.QueryRowContext(ctx, `
			WITH RECURSIVE blockers(pid) AS (
				SELECT blocker FROM unnest(pg_blocking_pids($1::int)) AS blocker
				UNION
				SELECT blocker FROM blockers, LATERAL unnest(pg_blocking_pids(blockers.pid)) AS blocker
			)
			SELECT EXISTS (SELECT 1 FROM blockers WHERE pid = $2::int)`, w.pid, holder.pid).Scan(&waiting)
		cancel()
		if err != nil {
			t.Fatalf("%s: ask Postgres whether backend %d waits for %d: %v", what, w.pid, holder.pid, err)
		}
		if waiting {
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

// requireRowFree fails unless another transaction can lock the row of table
// at once and finds it: the work waiting elsewhere must not have taken it yet.
func requireRowFree(t *testing.T, store *Store, table string, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var found int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE id = $1 FOR UPDATE NOWAIT`, id).Scan(&found); err != nil {
		t.Fatalf("the %s row %s must still be free to lock: %v", table, id, err)
	}
}

// A wait that belongs to another session does not count as the worker's: a
// session queued behind the same holder must not make a worker that has not
// started look blocked.
func TestRequireBlockedAttributesTheWaitToTheWorker(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, _ := newApplicationWithEnvironment(t, store, adminID)
	bystander, idle := newWorker(t, store), newWorker(t, store)
	holder := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, app.ID)
	t.Cleanup(func() { _ = holder.tx.Rollback() }) // before the workers' pools close
	waiting := pending(func() error {
		_, err := bystander.db.ExecContext(t.Context(), `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app.ID)
		return err
	})
	requireBlocked(t, store, "the bystander", holder, bystander, waiting)

	failure := make(chan string, 1)
	go func() {
		recorder := &fatalRecorder{TB: t}
		defer func() { failure <- recorder.message }()
		requireBlockedWithin(recorder, 300*time.Millisecond, store, "the idle worker", holder, idle, make(chan error))
	}()
	if message := <-failure; message != "the idle worker never waited for the lock" {
		t.Fatalf("a worker that never queued must not pass for a blocked one, the helper reported %q", message)
	}

	if err := holder.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "the bystander", waiting); err != nil {
		t.Fatal(err)
	}
}

// fatalRecorder lets a test observe the failure of a helper that would
// otherwise fail the test.
type fatalRecorder struct {
	testing.TB
	message string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.message = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func TestPostgresRegistrationWaitsForAnEnvironmentDeletionInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	registrar := newWorker(t, store)
	// What DeleteEnvironment holds from its first application statement to its commit.
	holder := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, app.ID)
	registration := pending(func() error {
		_, err := registrar.RegisterAgent(t.Context(), app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"})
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

// A registration holds the application row FOR SHARE from its first statement,
// and inserts its agent (which takes a share lock on the environment row too)
// only later. A deletion arriving in between must queue on the application row
// without having touched the environment: the test holds the share lock alone,
// watches the deletion wait, proves the environment row is still free, and only
// then inserts the agent.
func TestPostgresEnvironmentDeletionWaitsForARegistrationInFlight(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	deleter := newWorker(t, store)
	registration := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app.ID)
	deletion := pending(func() error { return deleter.DeleteEnvironment(t.Context(), adminID, app.ID, env.ID) })
	requireBlocked(t, store, "environment deletion", registration, deleter, deletion)
	requireRowFree(t, store, "environments", env.ID)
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

// Every writer that affects policy assignment scope takes the organization
// row, then the application row, then the environment: anything holding the
// organization row (an assignment, an administrator change) goes first, and
// the work queued behind it has not yet taken the application row.
func TestPostgresApplicationDeletionLocksTheOrganizationBeforeTheApplication(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, _ := newApplicationWithEnvironment(t, store, adminID)
	deleter := newWorker(t, store)

	org := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID)
	deletion := pending(func() error { return deleter.DeleteApplication(t.Context(), adminID, app.ID) })
	requireBlocked(t, store, "application deletion", org, deleter, deletion)
	requireRowFree(t, store, "applications", app.ID)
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
	deleter := newWorker(t, store)

	org := beginLocked(t, store, `SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE`, store.organizationID)
	deletion := pending(func() error { return deleter.DeleteEnvironment(t.Context(), adminID, app.ID, env.ID) })
	requireBlocked(t, store, "environment deletion", org, deleter, deletion)
	requireRowFree(t, store, "applications", app.ID)
	requireRowFree(t, store, "environments", env.ID)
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
	deleter := newWorker(t, store)
	registration := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, app.ID)
	deletion := pending(func() error { return deleter.DeleteApplication(t.Context(), adminID, app.ID) })
	requireBlocked(t, store, "application deletion behind a registration", registration, deleter, deletion)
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

// Rotations racing on one version, parked together on the application row by
// a write in flight, are decided when it commits: one wins, every other
// answers the stale-version conflict, and the winner's secret is the stored one.
func TestPostgresConcurrentRotationsHaveOneWinner(t *testing.T) {
	store, adminID := openSeededStore(t)
	app, env := newApplicationWithEnvironment(t, store, adminID)
	const racers = 4
	workers := make([]worker, racers)
	for i := range workers {
		workers[i] = newWorker(t, store)
	}
	holder := beginLocked(t, store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, app.ID)
	secrets := make([]control.ApplicationSecret, racers)
	done := make([]chan error, racers)
	for i, w := range workers {
		done[i] = pending(func() (err error) {
			secrets[i], err = w.RotateApplicationSecret(t.Context(), adminID, app.ID, 1)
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
	if _, err := store.RegisterAgent(t.Context(), app.ID, secrets[winner].Secret, control.Agent{EnvironmentID: env.ID, Hostname: "winner-1", Version: "1.0.0"}); err != nil {
		t.Fatalf("the winner's secret must be the stored one: %v", err)
	}
	if _, err := store.RegisterAgent(t.Context(), app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "first-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the first secret must stop working, got %v", err)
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
	for name, read := range map[string]func(*Store) (control.Application, error){
		"get": func(s *Store) (control.Application, error) { return s.GetApplication(ctx, app.ID) },
		"list": func(s *Store) (control.Application, error) {
			apps, err := s.ListApplications(ctx, nil)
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
