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
	for _, tc := range []struct {
		name         string
		existingUser bool
	}{
		{"existing installation", true},
		{"fresh database", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := scratchConn(t)
			ctx := t.Context()
			if err := applyPostgresMigrations(ctx, conn, all[:marker]); err != nil {
				t.Fatalf("apply migrations before the marker: %v", err)
			}
			if tc.existingUser {
				if _, err := conn.ExecContext(ctx, `
					INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
					INSERT INTO users (id, organization_id, email, name, password_hash)
					VALUES ('usr_existing', 'org_default', 'existing@example.test', 'Existing', 'hash')`); err != nil {
					t.Fatalf("create existing user: %v", err)
				}
			}
			if err := applyPostgresMigrations(ctx, conn, all); err != nil {
				t.Fatalf("apply the marker migration: %v", err)
			}
			var initialized bool
			if err := conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM installation_state)`).Scan(&initialized); err != nil {
				t.Fatalf("read installation state: %v", err)
			}
			if initialized != tc.existingUser {
				t.Fatalf("initialized=%v, want %v", initialized, tc.existingUser)
			}
		})
	}
}
