package migrations

import (
	"context"
	"database/sql"
	"errors"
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
