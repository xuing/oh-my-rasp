package migrations

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

// scratchConn returns a connection whose search_path is a fresh schema of the
// integration database, dropped when the test ends. Extensions resolve from
// public.
func scratchConn(t *testing.T) *sql.Conn {
	t.Helper()
	dsn := testenv.Require(t, testenv.PostgresDSN)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	if err := pgtest.EnsureCitext(ctx, db, PostgresMigrationLockID); err != nil {
		t.Fatalf("install citext: %v", err)
	}
	schema := fmt.Sprintf("migration_test_%d", time.Now().UnixNano())
	if _, err := db.ExecContext(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
	})
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("acquire connection: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.ExecContext(ctx, `SET search_path TO `+schema+`, public`); err != nil {
		t.Fatalf("set search_path: %v", err)
	}
	return conn
}

func TestPostgresMigrationLeavesNoTraceWhenItsRecordFails(t *testing.T) {
	conn := scratchConn(t)
	ctx := t.Context()
	err := applyPostgresMigrations(ctx, conn, []Migration{
		{Version: 1, Name: "001_create_kept.sql", Path: "test/001_create_kept.sql", SQL: `CREATE TABLE kept (id INT)`},
		// The migration records itself, so the runner's own record collides
		// after the migration's DDL has run.
		{Version: 2, Name: "002_collide.sql", Path: "test/002_collide.sql", SQL: `
			CREATE TABLE half_applied (id INT);
			INSERT INTO schema_migrations (version, name) VALUES (2, 'collide')`},
	})
	if err == nil || !strings.Contains(err.Error(), "record test/002_collide.sql") {
		t.Fatalf("expected the record of migration 2 to fail, got %v", err)
	}

	applied, err := appliedVersions(ctx, conn)
	if err != nil {
		t.Fatalf("read applied versions: %v", err)
	}
	if !applied[1] || applied[2] || len(applied) != 1 {
		t.Fatalf("expected only migration 1 recorded, got %v", applied)
	}
	for table, wantExists := range map[string]bool{"kept": true, "half_applied": false} {
		var name sql.NullString
		if err := conn.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, table).Scan(&name); err != nil {
			t.Fatalf("look up %s: %v", table, err)
		}
		if name.Valid != wantExists {
			t.Fatalf("table %s exists=%v, want %v", table, name.Valid, wantExists)
		}
	}
}

func TestInstallationMarkerCountsExistingInstallationsAsInitialized(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	marker := slices.IndexFunc(all, func(m Migration) bool { return strings.HasPrefix(m.Name, "039_") })
	if marker < 0 {
		t.Fatal("installation marker migration not found")
	}
	const org = `INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');`
	for _, tc := range []struct {
		name     string
		existing string // data created before the marker migration runs
	}{
		{"existing user", org + `
			INSERT INTO users (id, organization_id, email, name, password_hash)
			VALUES ('usr_existing', 'org_default', 'existing@example.test', 'Existing', 'hash')`},
		// The admin was deleted, so none of these installations has a user.
		{"application and no users", org + `
			INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview)
			VALUES ('app_existing', 'org_default', 'Existing', 'hash', 'preview')`},
		{"policy and no users", org + `
			INSERT INTO policies (id, organization_id, name) VALUES ('pol_existing', 'org_default', 'Existing')`},
		{"organization and no users", org},
		{"system setting and no users", `INSERT INTO system_settings (key, value) VALUES ('existing', '{}'::jsonb)`},
		{"audit log and no users", `INSERT INTO audit_logs (id, action, resource) VALUES ('aud_existing', 'user.delete', 'usr_admin')`},
		// event_ingest_outbox has no foreign keys, so events outlive every checked table.
		{"event outbox only", `INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, message, occurred_at)
			VALUES ('evt_existing', 'test', 'app_gone', 'env_gone', 'agt_gone', 'kept', now())`},
		{"fresh database", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := scratchConn(t)
			ctx := t.Context()
			if err := applyPostgresMigrations(ctx, conn, all[:marker]); err != nil {
				t.Fatalf("apply migrations before the marker: %v", err)
			}
			if tc.existing != "" {
				if _, err := conn.ExecContext(ctx, tc.existing); err != nil {
					t.Fatalf("create existing data: %v", err)
				}
			}
			if err := applyPostgresMigrations(ctx, conn, all); err != nil {
				t.Fatalf("apply the marker migration: %v", err)
			}
			var initialized bool
			if err := conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM installation_state)`).Scan(&initialized); err != nil {
				t.Fatalf("read installation state: %v", err)
			}
			if want := tc.existing != ""; initialized != want {
				t.Fatalf("initialized=%v, want %v", initialized, want)
			}
		})
	}
}

// An installation upgraded to the release that records each user's last
// sign-in gets the time of every account's newest retained successful
// sign-in; an account whose audit history holds none stays without one.
func TestLastSignInIsBackfilledFromTheAuditLog(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	column := slices.IndexFunc(all, func(m Migration) bool { return strings.HasSuffix(m.Name, "_add_user_last_login.sql") })
	if column < 0 {
		t.Fatal("the last sign-in migration was not found")
	}
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:column]); err != nil {
		t.Fatalf("apply the migrations before the column: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `
		INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
		INSERT INTO users (id, organization_id, email, name, password_hash) VALUES
			('usr_history', 'org_default', 'history@example.test', 'History', 'hash'),
			('usr_quiet', 'org_default', 'quiet@example.test', 'Quiet', 'hash'),
			('usr_new', 'org_default', 'new@example.test', 'New', 'hash');
		INSERT INTO audit_logs (id, actor_id, action, resource, created_at) VALUES
			('aud_1', 'usr_history', 'auth.login', 'session', '2026-01-01 10:00:00+00'),
			('aud_2', 'usr_history', 'auth.login', 'session', '2026-03-05 08:30:00+00'),
			('aud_3', 'usr_history', 'auth.login', 'session', '2026-02-01 12:00:00+00'),
			('aud_4', 'usr_history', 'auth.logout', 'session', '2026-04-01 09:00:00+00'),
			('aud_5', 'usr_quiet', 'auth.logout', 'session', '2026-04-01 09:00:00+00'),
			('aud_6', 'usr_quiet', 'user.update', 'usr_quiet', '2026-04-02 09:00:00+00'),
			('aud_7', 'usr_gone', 'auth.login', 'session', '2026-04-03 09:00:00+00');
	`); err != nil {
		t.Fatalf("create the installation to upgrade: %v", err)
	}
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
		t.Fatalf("apply the migrations from the column on: %v", err)
	}

	rows, err := conn.QueryContext(ctx, `SELECT id, last_login_at FROM users ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var id string
		var at sql.NullTime
		if err := rows.Scan(&id, &at); err != nil {
			t.Fatal(err)
		}
		got[id] = "none"
		if at.Valid {
			got[id] = at.Time.UTC().Format(time.RFC3339)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"usr_history": "2026-03-05T08:30:00Z", // the newest successful sign-in, not the newest entry
		"usr_quiet":   "none",
		"usr_new":     "none",
	}
	for id, at := range want {
		if got[id] != at {
			t.Errorf("%s: last sign-in %s, want %s", id, got[id], at)
		}
	}
}

// dependencyInventoryMigration is the index of the migration that moves
// dependencies, found by its name because its number changes when slices merge.
func dependencyInventoryMigration(t *testing.T, all []Migration) int {
	t.Helper()
	move := slices.IndexFunc(all, func(m Migration) bool {
		return strings.HasSuffix(m.Name, "_move_dependencies_to_environment_inventory.sql")
	})
	if move < 0 {
		t.Fatal("dependency inventory migration not found")
	}
	return move
}

func currentSchema(t *testing.T, conn *sql.Conn) string {
	t.Helper()
	var schema string
	if err := conn.QueryRowContext(t.Context(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

// siblingConn is another connection to a scratch schema.
func siblingConn(t *testing.T, schema string) *sql.Conn {
	t.Helper()
	ctx := t.Context()
	db, err := sql.Open("pgx", os.Getenv("OHMYRASP_POSTGRES_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sibling, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sibling.Close() })
	if _, err := sibling.ExecContext(ctx, `SET search_path TO `+schema+`, public`); err != nil {
		t.Fatal(err)
	}
	return sibling
}

// Dependencies move to the environment-aware table in one transaction: every
// row is converted with its id, agent and timestamps, its environment stays
// unknown until re-observed, its risk columns are computed from the stored
// vulnerabilities, and the old table is gone.
func TestDependencyInventoryMigrationConvertsRowsAndRetiresTheOldTable(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	move := dependencyInventoryMigration(t, all)
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:move]); err != nil {
		t.Fatalf("apply migrations before the move: %v", err)
	}
	const (
		first = "2026-01-02T03:04:05Z"
		last  = "2026-06-07T08:09:10Z"
	)
	for _, statement := range []string{
		`INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_1', 'org_default', 'App', 'h', 'p')`,
		`INSERT INTO environments (id, application_id, name, kind) VALUES ('env_1', 'app_1', 'production', 'production')`,
		`INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at) VALUES ('agt_1', 'app_1', 'env_1', 'host', 'java', '1', 'online', now())`,
		`INSERT INTO dependency_inventory (id, application_id, agent_id, name, version, ecosystem, package_path, licenses, vulnerabilities, first_observed_at, last_observed_at)
			VALUES ('dep_risky', 'app_1', 'agt_1', 'log4j-core', '2.14', 'maven', 'a/b.jar', '["Apache-2.0"]',
			'[{"id":"CVE-LOW","severity":"low","cvss":3.1},{"id":"CVE-KEV","severity":"critical","cvss":9.84,"known_exploited":true},{"id":"X","severity":""}]',
			'` + first + `', '` + last + `')`,
		`INSERT INTO dependency_inventory (id, application_id, agent_id, name, version, ecosystem, vulnerabilities, first_observed_at, last_observed_at)
			VALUES ('dep_odd', 'app_1', NULL, 'odd', '1', 'npm', '[{"id":"GHSA","severity":"bogus"}]', '` + first + `', '` + last + `')`,
		`INSERT INTO dependency_inventory (id, application_id, name, version, ecosystem, first_observed_at, last_observed_at)
			VALUES ('dep_clean', 'app_1', 'clean', '1', 'npm', '` + first + `', '` + last + `')`,
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatalf("seed legacy data: %v\n%s", err, statement)
		}
	}
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
		t.Fatalf("apply the move: %v", err)
	}

	var legacy sql.NullString
	if err := conn.QueryRowContext(ctx, `SELECT to_regclass('dependency_inventory')::text`).Scan(&legacy); err != nil || legacy.Valid {
		t.Fatalf("the old table must be gone: %v %v", legacy, err)
	}
	type converted struct {
		environment sql.NullString
		agent       sql.NullString
		rank        int
		cvss        float64
		exploited   bool
		path        string
		first, last string
	}
	want := map[string]converted{
		"dep_risky": {agent: sql.NullString{String: "agt_1", Valid: true}, rank: 5, cvss: 9.84, exploited: true, path: "a/b.jar", first: first, last: last},
		"dep_odd":   {rank: 1, first: first, last: last},
		"dep_clean": {first: first, last: last},
	}
	rows, err := conn.QueryContext(ctx, `SELECT id, environment_id, agent_id, severity_rank, max_cvss, known_exploited, package_path,
		to_char(first_observed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), to_char(last_observed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM application_dependencies`)
	if err != nil {
		t.Fatalf("read converted rows: %v", err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var id string
		var got converted
		if err := rows.Scan(&id, &got.environment, &got.agent, &got.rank, &got.cvss, &got.exploited, &got.path, &got.first, &got.last); err != nil {
			t.Fatal(err)
		}
		if got != want[id] {
			t.Fatalf("%s: converted to %+v, want %+v", id, got, want[id])
		}
		seen++
	}
	if seen != len(want) {
		t.Fatalf("converted %d rows, want %d", seen, len(want))
	}

	// One row per application, environment, package, version and ecosystem,
	// where an unknown environment counts as one value.
	if _, err := conn.ExecContext(ctx, `INSERT INTO application_dependencies (id, application_id, name, version, ecosystem) VALUES ('dep_dup', 'app_1', 'clean', '1', 'npm')`); err == nil {
		t.Fatal("a second row of the same grain must be refused")
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO application_dependencies (id, application_id, environment_id, name, version, ecosystem) VALUES ('dep_env', 'app_1', 'env_1', 'clean', '1', 'npm')`); err != nil {
		t.Fatalf("the same package in an environment is its own row: %v", err)
	}
}

// A report an old API replica is still writing when the move starts is either
// in the copy or refused: the move waits for the writer in flight, copies its
// committed change, and a writer arriving meanwhile fails once the old table is
// gone, instead of committing into a table that was copied away.
func TestDependencyInventoryMigrationExcludesOldWriters(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	move := dependencyInventoryMigration(t, all)
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:move]); err != nil {
		t.Fatalf("apply migrations before the move: %v", err)
	}
	for _, statement := range []string{
		`INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_1', 'org_default', 'App', 'h', 'p')`,
		`INSERT INTO dependency_inventory (id, application_id, name, version, ecosystem, vulnerabilities)
			VALUES ('dep_1', 'app_1', 'lib', '1', 'maven', '[]'), ('dep_2', 'app_1', 'other', '1', 'maven', '[]')`,
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatalf("seed legacy data: %v", err)
		}
	}

	// The old replica has its report open when the move starts.
	schema := currentSchema(t, conn)
	inFlight, err := siblingConn(t, schema).BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inFlight.Rollback() }()
	if _, err := inFlight.ExecContext(ctx, `UPDATE dependency_inventory SET vulnerabilities = '[{"id":"CVE-NEW","severity":"critical"}]' WHERE id = 'dep_1'`); err != nil {
		t.Fatal(err)
	}
	moved := make(chan error, 1)
	migrator := backendPID(t, conn)
	go func() { moved <- applyPostgresMigrations(ctx, conn, all) }()
	observer := siblingConn(t, schema)
	waitForLock(t, observer, migrator, "dependency_inventory", "AccessExclusiveLock")

	// The late writer touches another row than the report in flight, so what
	// it waits for is the table lock, not a row.
	late := siblingConn(t, schema)
	lateWriter := backendPID(t, late)
	lateWrite := make(chan error, 1)
	go func() {
		_, err := late.ExecContext(ctx, `UPDATE dependency_inventory SET package_path = 'late' WHERE id = 'dep_2'`)
		lateWrite <- err
	}()
	waitForLock(t, observer, lateWriter, "dependency_inventory", "RowExclusiveLock")

	if err := inFlight.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-moved; err != nil {
		t.Fatalf("apply the move: %v", err)
	}
	if err := <-lateWrite; err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("a writer that arrives during the move must fail loudly, got %v", err)
	}
	var vulnerabilities string
	if err := conn.QueryRowContext(ctx, `SELECT vulnerabilities::text FROM application_dependencies WHERE id = 'dep_1'`).Scan(&vulnerabilities); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(vulnerabilities, "CVE-NEW") {
		t.Fatalf("the committed report was lost in the move: %s", vulnerabilities)
	}
}

// backendPID is the server process behind conn.
func backendPID(t *testing.T, conn *sql.Conn) int {
	t.Helper()
	var pid int
	if err := conn.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// waitForLock returns once the backend pid waits for a lock of the given mode
// on the relation, as observed from another connection of the test's schema.
func waitForLock(t *testing.T, observer *sql.Conn, pid int, relation, mode string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := observer.QueryRowContext(t.Context(), `
			SELECT EXISTS (SELECT 1 FROM pg_locks
				WHERE pid = $1 AND locktype = 'relation' AND relation = to_regclass($2)::oid AND mode = $3 AND NOT granted)`, pid, relation, mode).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("backend %d never waited for %s on %s", pid, mode, relation)
}

// An old replica deleting an agent holds the agents table and, once its
// ON DELETE SET NULL action runs, needs the legacy table. The move must not
// hold the legacy table while it waits for the agents table, or the two wait
// for each other and the database aborts one of them. The deletion here is a
// real statement, paused inside by a trigger at the point where it holds the
// agents table and has not touched the legacy one.
func TestDependencyInventoryMigrationDoesNotDeadlockWithAnAgentDeletion(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	move := dependencyInventoryMigration(t, all)
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:move]); err != nil {
		t.Fatalf("apply migrations before the move: %v", err)
	}
	gateKey := time.Now().UnixNano() % 1_000_000_000
	for _, statement := range []string{
		`INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_1', 'org_default', 'App', 'h', 'p')`,
		`INSERT INTO environments (id, application_id, name, kind) VALUES ('env_1', 'app_1', 'production', 'production')`,
		`INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at) VALUES ('agt_1', 'app_1', 'env_1', 'host', 'java', '1', 'online', now())`,
		`INSERT INTO dependency_inventory (id, application_id, agent_id, name, version, ecosystem) VALUES ('dep_1', 'app_1', 'agt_1', 'lib', '1', 'maven')`,
		fmt.Sprintf(`CREATE FUNCTION pause_agent_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN PERFORM pg_advisory_lock(%[1]d); PERFORM pg_advisory_unlock(%[1]d); RETURN OLD; END $$`, gateKey),
		`CREATE TRIGGER pause_agent_deletion BEFORE DELETE ON agents FOR EACH ROW EXECUTE FUNCTION pause_agent_deletion()`,
	} {
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			t.Fatalf("seed: %v\n%s", err, statement)
		}
	}
	schema := currentSchema(t, conn)
	gate := siblingConn(t, schema)
	if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, gateKey); err != nil {
		t.Fatal(err)
	}
	observer := siblingConn(t, schema)

	deleter := siblingConn(t, schema)
	deleterPID := backendPID(t, deleter)
	deleted := make(chan error, 1)
	go func() {
		_, err := deleter.ExecContext(ctx, `DELETE FROM agents WHERE id = 'agt_1'`)
		deleted <- err
	}()
	waitForAdvisoryLock(t, observer, deleterPID, gateKey)

	moved := make(chan error, 1)
	migrator := backendPID(t, conn)
	go func() { moved <- applyPostgresMigrations(ctx, conn, all) }()
	waitForLock(t, observer, migrator, "agents", "ShareRowExclusiveLock")

	if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, gateKey); err != nil {
		t.Fatal(err)
	}
	for name, result := range map[string]chan error{"the agent deletion": deleted, "the move": moved} {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("%s failed: %v", name, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s never finished", name)
		}
	}
	var agent sql.NullString
	if err := conn.QueryRowContext(ctx, `SELECT agent_id FROM application_dependencies WHERE id = 'dep_1'`).Scan(&agent); err != nil || agent.Valid {
		t.Fatalf("the deletion's effect must be in the copy: agent %v (%v)", agent, err)
	}
}

// waitForAdvisoryLock returns once the backend pid waits for the advisory lock.
func waitForAdvisoryLock(t *testing.T, observer *sql.Conn, pid int, key int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := observer.QueryRowContext(t.Context(), `
			SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = $1 AND locktype = 'advisory' AND NOT granted AND objid = $2::oid)`, pid, key).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("backend %d never waited for advisory lock %d", pid, key)
}

// The assignment model replaces the policy pointers in the same transaction
// that creates it: each pointer that meets the invariants of an assignment
// becomes one full assignment, the others are recorded in the audit log with
// the old pointer and leave their scope inheriting, and the pointer columns are
// gone.
func TestPolicyPointersBecomeAssignments(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	upgrade := slices.IndexFunc(all, func(m Migration) bool {
		return strings.HasSuffix(m.Name, "_replace_policy_pointers_with_assignments.sql")
	})
	if upgrade < 0 {
		t.Fatal("assignment migration not found")
	}
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:upgrade]); err != nil {
		t.Fatalf("apply migrations before the upgrade: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `
		INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization'), ('org_two', 'Second Organization');
		INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES
			('app_live', 'org_default', 'Live', 'hash', 'preview'),
			('app_gone', 'org_default', 'Gone', 'hash', 'preview'),
			('app_other', 'org_default', 'Other', 'hash', 'preview'),
			('app_empty', 'org_default', 'Empty', 'hash', 'preview'),
			('app_archived', 'org_default', 'Archived', 'hash', 'preview'),
			('app_cross', 'org_default', 'Cross', 'hash', 'preview'),
			('app_half', 'org_default', 'Half', 'hash', 'preview'),
			('app_zero', 'org_default', 'Zero', 'hash', 'preview'),
			('app_two', 'org_two', 'Two', 'hash', 'preview');
		UPDATE applications SET deleted_at = now() WHERE id = 'app_gone';
		INSERT INTO environments (id, application_id, name, kind) VALUES
			('env_live', 'app_live', 'production', 'production'),
			('env_dangling', 'app_live', 'staging', 'staging'),
			('env_foreign', 'app_live', 'testing', 'staging'),
			('env_own', 'app_other', 'production', 'production'),
			('env_half', 'app_live', 'qa', 'staging');
		INSERT INTO policies (id, organization_id, name, application_id, archived_at) VALUES
			('pol_a', 'org_default', 'A', NULL, NULL),
			('pol_other', 'org_default', 'Other application', 'app_other', NULL),
			('pol_empty', 'org_default', 'Empty', NULL, NULL),
			('pol_archived', 'org_default', 'Archived', NULL, now()),
			('pol_two', 'org_two', 'Two', 'app_two', NULL),
			('pol_cross', 'org_two', 'Shared by the other organization', NULL, NULL),
			('pol_zero', 'org_default', 'Zero', NULL, NULL);
		INSERT INTO policy_versions (policy_id, version, status, rules, canary_percent) VALUES
			('pol_a', 1, 'active', '[{"name": "r"}]', 100),
			('pol_a', 2, 'canary', '[{"name": "r2"}]', 25),
			('pol_other', 1, 'active', '[{"name": "o"}]', 100),
			('pol_empty', 1, 'active', '[]', 100),
			('pol_archived', 1, 'active', '[{"name": "x"}]', 100),
			('pol_two', 1, 'active', '[{"name": "t"}]', 100),
			('pol_cross', 1, 'active', '[{"name": "c"}]', 100),
			('pol_zero', 0, 'active', '[{"name": "z"}]', 100);
		UPDATE organizations SET policy_id = 'pol_a', policy_version = 1 WHERE id = 'org_default';
		UPDATE organizations SET policy_id = 'pol_two', policy_version = 1 WHERE id = 'org_two';
		UPDATE applications SET policy_id = 'pol_a', policy_version = 2 WHERE id IN ('app_live', 'app_gone');
		UPDATE applications SET policy_id = 'pol_empty', policy_version = 1 WHERE id = 'app_empty';
		UPDATE applications SET policy_id = 'pol_archived', policy_version = 1 WHERE id = 'app_archived';
		UPDATE applications SET policy_id = 'pol_other', policy_version = 1 WHERE id = 'app_other';
		UPDATE environments SET policy_id = 'pol_a', policy_version = 9 WHERE id = 'env_dangling';
		UPDATE environments SET policy_id = 'pol_other', policy_version = 1 WHERE id = 'env_foreign';
		UPDATE environments SET policy_id = 'pol_other', policy_version = 1 WHERE id = 'env_own';
		UPDATE applications SET policy_id = 'pol_cross', policy_version = 1 WHERE id = 'app_cross';
		UPDATE applications SET policy_id = 'pol_a', policy_version = NULL WHERE id = 'app_half';
		UPDATE applications SET policy_id = 'pol_zero', policy_version = 0 WHERE id = 'app_zero';
		UPDATE environments SET policy_id = NULL, policy_version = 7 WHERE id = 'env_half';
	`); err != nil {
		t.Fatalf("create pointers: %v", err)
	}
	// The upgrade ran while an installation could hold several organizations,
	// which the later move to one tenant refuses; it is checked as it left them.
	if err := applyPostgresMigrations(ctx, conn, all[:upgrade+1]); err != nil {
		t.Fatalf("apply the upgrade: %v", err)
	}

	rows, err := conn.QueryContext(ctx, `
		SELECT organization_id, revision, scope_key, policy_id, policy_version, canary_percent, baseline_policy_id IS NULL, superseded_at IS NULL
		FROM policy_assignments ORDER BY organization_id, revision`)
	if err != nil {
		t.Fatalf("read assignments: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var revision, version, percent int
		var organization, scope, policy string
		var noBaseline, current bool
		if err := rows.Scan(&organization, &revision, &scope, &policy, &version, &percent, &noBaseline, &current); err != nil {
			t.Fatal(err)
		}
		if !noBaseline || !current {
			t.Fatalf("%s: carried assignments are full and current", scope)
		}
		got = append(got, fmt.Sprintf("%s %d %s %s@%d %d%%", organization, revision, scope, policy, version, percent))
	}
	want := []string{
		"org_default 1 organization pol_a@1 100%", "org_default 2 application:app_live pol_a@2 100%",
		"org_default 3 application:app_other pol_other@1 100%", "org_default 4 environment:env_own pol_other@1 100%",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("assignments %v, want %v", got, want)
	}
	var revision int
	if err := conn.QueryRowContext(ctx, `SELECT assignment_revision FROM organizations WHERE id = 'org_default'`).Scan(&revision); err != nil || revision != 4 {
		t.Fatalf("organization revision %d, %v", revision, err)
	}

	// Every pointer that was not carried, and every carried canary, leaves one
	// audit record saying what the pointer was and why.
	type record struct {
		action, resource string
		details          map[string]any
	}
	skipped := func(organization, scope string, policy any, version any, note string) record {
		return record{"policy.assignment.migration_skipped", scope, map[string]any{"organization_id": organization, "scope": scope, "policy_id": policy, "version": version, "note": note}}
	}
	records := []record{
		{"policy.assignment.migrate", "<the assignment>", map[string]any{"organization_id": "org_default", "scope": "application:app_live", "policy_id": "pol_a", "version": 2,
			"note": "A canary of 25% now covers every agent of the scope."}},
		skipped("org_default", "application:app_gone", "pol_a", 2, "The scope was deleted, so its policy was not carried over."),
		skipped("org_default", "environment:env_dangling", "pol_a", 9, "The assigned policy version no longer exists, so nothing was carried over."),
		skipped("org_default", "application:app_empty", "pol_empty", 1, "The assigned policy version has no rules, so nothing was carried over."),
		skipped("org_default", "application:app_archived", "pol_archived", 1, "The assigned policy is archived, so nothing was carried over."),
		skipped("org_default", "environment:env_foreign", "pol_other", 1, "The assigned policy belongs to an application this scope is not part of, so nothing was carried over."),
		skipped("org_two", "organization", "pol_two", 1, "The assigned policy belongs to an application this scope is not part of, so nothing was carried over."),
		skipped("org_default", "application:app_cross", "pol_cross", 1, "The assigned policy belongs to another organization, so nothing was carried over."),
		skipped("org_default", "application:app_half", "pol_a", nil, "The scope named a policy but no version of it, so nothing was carried over."),
		skipped("org_default", "environment:env_half", nil, 7, "The scope named version 7 of no policy, so nothing was carried over."),
		skipped("org_default", "application:app_zero", "pol_zero", 0, "The scope named version 0, which no version can have, so nothing was carried over."),
	}
	canonical := func(r record) string {
		encoded, err := json.Marshal(r.details)
		if err != nil {
			t.Fatal(err)
		}
		return r.action + " " + r.resource + " " + string(encoded)
	}
	var expected []string
	for _, r := range records {
		expected = append(expected, canonical(r))
	}
	auditRows, err := conn.QueryContext(ctx, `SELECT action, CASE WHEN resource LIKE 'pas\_%' THEN '<the assignment>' ELSE resource END, details::text FROM audit_logs`)
	if err != nil {
		t.Fatal(err)
	}
	defer auditRows.Close()
	var recorded []string
	for auditRows.Next() {
		var r record
		var details string
		if err := auditRows.Scan(&r.action, &r.resource, &details); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(details), &r.details); err != nil {
			t.Fatal(err)
		}
		recorded = append(recorded, canonical(r))
	}
	slices.Sort(expected)
	slices.Sort(recorded)
	if !slices.Equal(recorded, expected) {
		t.Fatalf("audit records:\n%s\nwant:\n%s", strings.Join(recorded, "\n"), strings.Join(expected, "\n"))
	}

	for table, column := range map[string]string{"organizations": "policy_id", "applications": "policy_version", "environments": "policy_id", "agents": "policy_id", "policy_versions": "canary_percent"} {
		var exists bool
		if err := conn.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`,
			table, column).Scan(&exists); err != nil || exists {
			t.Fatalf("%s.%s survived the upgrade (%v)", table, column, err)
		}
	}
	// A version numbered below 1 is history the upgrade keeps; the store never
	// reuses or allocates over it (postgres: TestLegacyVersionNumbersAreNeverReusedOrBuiltOn).
	var legacy int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM policy_versions WHERE policy_id = 'pol_zero' AND version = 0`).Scan(&legacy); err != nil || legacy != 1 {
		t.Fatalf("the version numbered 0 after the upgrade: %d rows, %v", legacy, err)
	}
	var empty, full int
	if err := conn.QueryRowContext(ctx, `SELECT rule_count FROM policy_versions WHERE policy_id = 'pol_empty'`).Scan(&empty); err != nil || empty != 0 {
		t.Fatalf("rule_count of an empty version: %d, %v", empty, err)
	}
	if err := conn.QueryRowContext(ctx, `SELECT rule_count FROM policy_versions WHERE policy_id = 'pol_a' AND version = 1`).Scan(&full); err != nil || full != 1 {
		t.Fatalf("rule_count of a version with one rule: %d, %v", full, err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO policy_versions (policy_id, version, rules, rule_count) VALUES ('pol_a', 3, '[{"name": "x"}]', 0)`); err == nil || !strings.Contains(err.Error(), "policy_versions_rule_count_check") {
		t.Fatalf("a version whose count disagrees with its rules must be refused: %v", err)
	}
}

// The upgrade rewrites every stored runtime state into the form Go writes
// back after reading it, so the agent views' SQL and Go read each one alike:
// unknown members and zero values go, and a state that reports nothing or
// that Go cannot read is removed.
func TestRuntimeStatesBecomeCanonical(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	upgrade := slices.IndexFunc(all, func(m Migration) bool {
		return strings.HasSuffix(m.Name, "_replace_policy_pointers_with_assignments.sql")
	})
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:upgrade]); err != nil {
		t.Fatalf("apply migrations before the upgrade: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `
		INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
		INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app', 'org_default', 'App', 'hash', 'preview');
		INSERT INTO environments (id, application_id, name, kind) VALUES ('env', 'app', 'production', 'production');
	`); err != nil {
		t.Fatal(err)
	}
	states := []string{
		`{"installed_policy_version": 0}`,
		`{}`,
		`null`,
		`"text"`,
		`[1]`,
		`{"installed_policy_id": "pol_a", "installed_policy_version": 4, "unknown": {"x": 1}}`,
		`{"installed_policy_version": "7"}`,
		`{"installed_policy_version": 1.0}`,
		`{"installed_policy_version": 1e2}`,
		`{"mode": null, "control_write_refused": false, "hook_misses_count": 0}`,
		`{"control_write_refused": "yes"}`,
		`{"hook_misses_suppressed": 9223372036854775807}`,
		`{"hook_misses_suppressed": 9223372036854775808}`,
		`{"hook_misses_count": -3, "java_version": ""}`,
		`{"mode": "block", "agent_line": "", "daemon_version": "1.0", "outside_request": "log"}`,
	}
	for i, state := range states {
		if _, err := conn.ExecContext(ctx, `INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at, labels)
			VALUES ($1, 'app', 'env', 'h', 'java', '1.0.0', 'online', now(), jsonb_build_object('runtime_state', $2::jsonb, 'kept', true))`, fmt.Sprintf("agt_%d", i), state); err != nil {
			t.Fatalf("state %s: %v", state, err)
		}
	}
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
		t.Fatalf("apply the upgrade: %v", err)
	}
	for i, state := range states {
		var stored sql.NullString
		var kept bool
		if err := conn.QueryRowContext(ctx, `SELECT (labels->'runtime_state')::text, labels->'kept' = 'true' FROM agents WHERE id = $1`, fmt.Sprintf("agt_%d", i)).Scan(&stored, &kept); err != nil {
			t.Fatal(err)
		}
		var asRead string
		if err := conn.QueryRowContext(ctx, `SELECT $1::jsonb::text`, state).Scan(&asRead); err != nil {
			t.Fatal(err)
		}
		want := control.ParseRuntimeState(asRead)
		if !kept {
			t.Fatalf("state %s: the other labels must stay", state)
		}
		if want == nil {
			if stored.Valid {
				t.Fatalf("state %s: Go reads nothing, the upgrade kept %s", state, stored.String)
			}
			continue
		}
		encoded, _ := json.Marshal(want)
		var equal bool
		if !stored.Valid || conn.QueryRowContext(ctx, `SELECT $1::jsonb = $2::jsonb`, stored.String, string(encoded)).Scan(&equal) != nil || !equal {
			t.Fatalf("state %s: stored %v, Go writes %s", state, stored, encoded)
		}
	}
}

// stepLog is a table the migrations of a step test write to, in order.
const stepLogTable = `CREATE TABLE step_log (seq SERIAL PRIMARY KEY, entry TEXT NOT NULL)`

func stepLogEntries(t *testing.T, conn *sql.Conn) []string {
	t.Helper()
	rows, err := conn.QueryContext(t.Context(), `SELECT entry FROM step_log ORDER BY seq`)
	if err != nil {
		t.Fatalf("read step_log: %v", err)
	}
	defer rows.Close()
	entries := []string{}
	for rows.Next() {
		var entry string
		if err := rows.Scan(&entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func logStep(entry string) Step {
	return func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO step_log (entry) VALUES ($1)`, entry)
		return err
	}
}

func TestPostgresMigrationStepsRunAfterTheirSQLInVersionOrder(t *testing.T) {
	conn := scratchConn(t)
	ctx := t.Context()
	err := applyPostgresMigrations(ctx, conn, []Migration{
		{Version: 1, Name: "001_create_log.sql", Path: "test/001", SQL: stepLogTable},
		{Version: 2, Name: "002_both.sql", Path: "test/002", SQL: `INSERT INTO step_log (entry) VALUES ('sql 2')`, Step: logStep("step 2")},
		{Version: 3, Name: "003_sql.sql", Path: "test/003", SQL: `INSERT INTO step_log (entry) VALUES ('sql 3')`},
		{Version: 4, Name: "004_step.sql", Path: "test/004", SQL: `SELECT 1`, Step: logStep("step 4")},
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got, want := stepLogEntries(t, conn), []string{"sql 2", "step 2", "sql 3", "step 4"}; !slices.Equal(got, want) {
		t.Fatalf("migrations ran as %v, expected %v", got, want)
	}
	rows, err := conn.QueryContext(ctx, `SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var recorded []string
	for rows.Next() {
		var version int
		var name string
		if err := rows.Scan(&version, &name); err != nil {
			t.Fatal(err)
		}
		recorded = append(recorded, fmt.Sprintf("%d %s", version, name))
	}
	if want := []string{"1 001_create_log.sql", "2 002_both.sql", "3 003_sql.sql", "4 004_step.sql"}; !slices.Equal(recorded, want) {
		t.Fatalf("recorded %v, expected %v", recorded, want)
	}
}

func TestPostgresMigrationStepFailureUndoesItsVersionAndARerunResumes(t *testing.T) {
	conn := scratchConn(t)
	ctx := t.Context()
	failing := func(ctx context.Context, tx *sql.Tx) error {
		if err := logStep("failing step")(ctx, tx); err != nil {
			return err
		}
		return errors.New("conversion failed")
	}
	migrations := []Migration{
		{Version: 1, Name: "001_create_log.sql", Path: "test/001", SQL: stepLogTable},
		{Version: 2, Name: "002_convert.sql", Path: "test/002", SQL: `CREATE TABLE converted (id INT); INSERT INTO step_log (entry) VALUES ('sql 2')`, Step: failing},
		{Version: 3, Name: "003_after.sql", Path: "test/003", SQL: `INSERT INTO step_log (entry) VALUES ('sql 3')`},
	}
	err := applyPostgresMigrations(ctx, conn, migrations)
	if err == nil || !strings.Contains(err.Error(), "apply test/002: conversion failed") {
		t.Fatalf("expected migration 2's step to fail, got %v", err)
	}
	applied, err := appliedVersions(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if !applied[1] || len(applied) != 1 {
		t.Fatalf("expected only migration 1 recorded, got %v", applied)
	}
	var converted sql.NullString
	if err := conn.QueryRowContext(ctx, `SELECT to_regclass('converted')::text`).Scan(&converted); err != nil {
		t.Fatal(err)
	}
	if converted.Valid || len(stepLogEntries(t, conn)) != 0 {
		t.Fatalf("migration 2 left its SQL or its step's rows behind: table %v, log %v", converted, stepLogEntries(t, conn))
	}

	migrations[1].Step = logStep("step 2")
	if err := applyPostgresMigrations(ctx, conn, migrations); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if got, want := stepLogEntries(t, conn), []string{"sql 2", "step 2", "sql 3"}; !slices.Equal(got, want) {
		t.Fatalf("the rerun ran %v, expected %v", got, want)
	}
}

// A migration that waits, say for a table lock an old replica holds, must see
// what that replica committed meanwhile. A transaction that kept the snapshot
// of its first statement (REPEATABLE READ, which a session may default to)
// would copy the table without those rows.
func TestPostgresMigrationsSeeRowsCommittedWhileTheyRun(t *testing.T) {
	conn := scratchConn(t)
	ctx := t.Context()
	if _, err := conn.ExecContext(ctx, `SET default_transaction_isolation = 'repeatable read'`); err != nil {
		t.Fatal(err)
	}
	if err := applyPostgresMigrations(ctx, conn, []Migration{
		{Version: 1, Name: "001_create_source.sql", Path: "test/001", SQL: `CREATE TABLE source (id INT); CREATE TABLE copied (id INT)`},
	}); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := conn.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("pgx", os.Getenv("OHMYRASP_POSTGRES_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	copyAfterAnotherCommit := func(ctx context.Context, tx *sql.Tx) error {
		if _, err := other.ExecContext(ctx, `INSERT INTO `+schema+`.source (id) VALUES (7)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO copied SELECT id FROM source`)
		return err
	}
	if err := applyPostgresMigrations(ctx, conn, []Migration{
		{Version: 1, Name: "001_create_source.sql", Path: "test/001", SQL: `SELECT 1`},
		{Version: 2, Name: "002_copy.sql", Path: "test/002", SQL: `SELECT count(*) FROM source`, Step: copyAfterAnotherCommit},
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var copied int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM copied`).Scan(&copied); err != nil {
		t.Fatal(err)
	}
	if copied != 1 {
		t.Fatalf("the migration copied %d rows; the row committed while it ran is missing", copied)
	}
}

// ApplyPostgresUpTo leaves a database as an older release left it: the
// migrations up to the version applied and recorded, none after; Apply then
// resumes from there.
func TestApplyPostgresUpToStopsAtItsVersion(t *testing.T) {
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	conn := scratchConn(t)
	var schema string
	if err := conn.QueryRowContext(t.Context(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	db, err := sql.Open("pgx", dsn+separator+"search_path="+schema+",public")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	recorded := func() []int {
		t.Helper()
		applied, err := appliedVersions(t.Context(), db)
		if err != nil {
			t.Fatal(err)
		}
		var versions []int
		for version := range applied {
			versions = append(versions, version)
		}
		slices.Sort(versions)
		return versions
	}
	versions := func(list []Migration) []int {
		var out []int
		for _, m := range list {
			out = append(out, m.Version)
		}
		return out
	}

	stop := all[len(all)/2].Version
	if err := ApplyPostgresUpTo(t.Context(), db, stop); err != nil {
		t.Fatal(err)
	}
	if got, want := recorded(), versions(all[:len(all)/2+1]); !slices.Equal(got, want) {
		t.Fatalf("after ApplyPostgresUpTo(%d): versions %v, expected %v", stop, got, want)
	}
	if err := Apply(t.Context(), db, Postgres); err != nil {
		t.Fatal(err)
	}
	if got, want := recorded(), versions(all); !slices.Equal(got, want) {
		t.Fatalf("after Apply: versions %v, expected %v", got, want)
	}
}
