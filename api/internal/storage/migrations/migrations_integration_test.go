package migrations

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/control"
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
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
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
