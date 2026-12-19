package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

const integrationAdminPassword = "postgres-test-admin-password"

// openSeededStore connects to the shared integration database, migrates and
// seeds it, and returns the store with the bootstrap admin's user ID. The
// database persists across runs, so tests must use fresh names.
func openSeededStore(t *testing.T) (*Store, string) {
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
	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	store := NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	session, _, err := store.Login(ctx, "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	return store, session.UserID
}

// openScratchDB migrates a fresh schema of the integration database and drops
// it when the test ends, for tests that need an uninitialized installation or
// delete records other tests rely on. Extensions resolve from public.
func openScratchDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	owner, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	if err := pgtest.EnsureCitext(t.Context(), owner, migrations.PostgresMigrationLockID); err != nil {
		t.Fatalf("install citext: %v", err)
	}
	schema := fmt.Sprintf("scratch_%d", time.Now().UnixNano())
	if _, err := owner.ExecContext(t.Context(), `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = owner.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		_ = owner.Close()
	})
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	db, err := sql.Open("pgx", dsn+separator+"search_path="+schema+",public")
	if err != nil {
		t.Fatalf("open scratch schema: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrations.Apply(t.Context(), db, migrations.Postgres); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	return db
}

// openScratchStore is openSeededStore on a schema of its own: the test sees
// only what it creates and leaves nothing behind for other tests to read.
func openScratchStore(t *testing.T) (*Store, string) {
	t.Helper()
	store := NewStore(openScratchDB(t), time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	session, _, err := store.Login(t.Context(), "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	return store, session.UserID
}
