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

// The assignment model replaces the policy pointers in the same transaction
// that creates it: each pointer of a live scope whose version exists becomes
// one full assignment, the others are recorded in the audit log, and the
// pointer columns are gone.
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
		INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
		INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES
			('app_live', 'org_default', 'Live', 'hash', 'preview'),
			('app_gone', 'org_default', 'Gone', 'hash', 'preview');
		UPDATE applications SET deleted_at = now() WHERE id = 'app_gone';
		INSERT INTO environments (id, application_id, name, kind) VALUES
			('env_live', 'app_live', 'production', 'production'),
			('env_dangling', 'app_live', 'staging', 'staging');
		INSERT INTO policies (id, organization_id, name) VALUES ('pol_a', 'org_default', 'A');
		INSERT INTO policy_versions (policy_id, version, status, rules, canary_percent) VALUES
			('pol_a', 1, 'active', '[{"name": "r"}]', 100),
			('pol_a', 2, 'canary', '[{"name": "r2"}]', 25);
		UPDATE organizations SET policy_id = 'pol_a', policy_version = 1;
		UPDATE applications SET policy_id = 'pol_a', policy_version = 2 WHERE id IN ('app_live', 'app_gone');
		UPDATE environments SET policy_id = 'pol_a', policy_version = 9 WHERE id = 'env_dangling';
	`); err != nil {
		t.Fatalf("create pointers: %v", err)
	}
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
		t.Fatalf("apply the upgrade: %v", err)
	}

	rows, err := conn.QueryContext(ctx, `
		SELECT revision, scope_key, policy_id, policy_version, canary_percent, baseline_policy_id IS NULL, superseded_at IS NULL
		FROM policy_assignments ORDER BY revision`)
	if err != nil {
		t.Fatalf("read assignments: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var revision, version, percent int
		var scope, policy string
		var noBaseline, current bool
		if err := rows.Scan(&revision, &scope, &policy, &version, &percent, &noBaseline, &current); err != nil {
			t.Fatal(err)
		}
		if !noBaseline || !current {
			t.Fatalf("%s: carried assignments are full and current", scope)
		}
		got = append(got, fmt.Sprintf("%d %s %s@%d %d%%", revision, scope, policy, version, percent))
	}
	want := []string{"1 organization pol_a@1 100%", "2 application:app_live pol_a@2 100%"}
	if !slices.Equal(got, want) {
		t.Fatalf("assignments %v, want %v", got, want)
	}
	var revision int
	if err := conn.QueryRowContext(ctx, `SELECT assignment_revision FROM organizations`).Scan(&revision); err != nil || revision != 2 {
		t.Fatalf("organization revision %d, %v", revision, err)
	}

	audits := map[string]string{}
	auditRows, err := conn.QueryContext(ctx, `SELECT details->>'scope', action FROM audit_logs`)
	if err != nil {
		t.Fatal(err)
	}
	defer auditRows.Close()
	for auditRows.Next() {
		var scope, action string
		if err := auditRows.Scan(&scope, &action); err != nil {
			t.Fatal(err)
		}
		audits[scope] = action
	}
	for scope, action := range map[string]string{
		"application:app_live":     "policy.assignment.migrate",
		"application:app_gone":     "policy.assignment.migrate_skip",
		"environment:env_dangling": "policy.assignment.migrate_skip",
	} {
		if audits[scope] != action {
			t.Fatalf("audit of %s: %q, want %q (all: %v)", scope, audits[scope], action, audits)
		}
	}
	if len(audits) != 3 {
		t.Fatalf("a full pointer needs no note: %v", audits)
	}

	for table, column := range map[string]string{"organizations": "policy_id", "applications": "policy_version", "environments": "policy_id", "agents": "policy_id", "policy_versions": "canary_percent"} {
		var exists bool
		if err := conn.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`,
			table, column).Scan(&exists); err != nil || exists {
			t.Fatalf("%s.%s survived the upgrade (%v)", table, column, err)
		}
	}
}
