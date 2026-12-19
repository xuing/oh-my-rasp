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
