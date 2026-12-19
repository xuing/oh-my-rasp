package migrations

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

// scratchConn returns a connection whose search_path is a fresh schema of the
// integration database, dropped when the test ends. Extensions resolve from
// public.
func scratchConn(t *testing.T) *sql.Conn {
	t.Helper()
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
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
		`INSERT INTO organizations (id, name) VALUES ('org_1', 'Org')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_1', 'org_1', 'App', 'h', 'p')`,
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
		`INSERT INTO organizations (id, name) VALUES ('org_1', 'Org')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_1', 'org_1', 'App', 'h', 'p')`,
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
		`INSERT INTO organizations (id, name) VALUES ('org_1', 'Org')`,
		`INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_1', 'org_1', 'App', 'h', 'p')`,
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
