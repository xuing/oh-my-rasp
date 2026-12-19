package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

const integrationAdminPassword = "postgres-test-admin-password"

// connectionStrings remembers the DSN (with its schema) each integration
// database handle was opened with, so a test can open a connection of its own
// to the same database.
var connectionStrings sync.Map // *sql.DB -> string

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
	connectionStrings.Store(db, dsn)
	ctx := t.Context()
	if err := migrations.Apply(ctx, db, migrations.Postgres); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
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
	db, _ := openScratchSchema(t, true)
	return db
}

// openScratchSchema opens a schema of its own on the test database, migrated
// when migrate is set, and returns the DSN that reaches it.
func openScratchSchema(t *testing.T, migrate bool) (*sql.DB, string) {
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
	scratchDSN := dsn + separator + "search_path=" + schema + ",public"
	db, err := sql.Open("pgx", scratchDSN)
	if err != nil {
		t.Fatalf("open scratch schema: %v", err)
	}
	connectionStrings.Store(db, scratchDSN)
	t.Cleanup(func() { _ = db.Close() })
	connectionStrings.Store(db, scratchDSN)
	if migrate {
		if err := migrations.Apply(t.Context(), db, migrations.Postgres); err != nil {
			t.Fatalf("apply migrations: %v", err)
		}
	}
	return db, scratchDSN
}

// must is value, or panics with err: for constructors whose input a test
// knows to be valid.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// inOrganization returns a store of a second organization in store's
// database, the state a multi-organization installation is in.
func inOrganization(t *testing.T, store *Store, organizationID string) *Store {
	t.Helper()
	if _, err := store.db.ExecContext(t.Context(), `INSERT INTO organizations (id, name) VALUES ($1, $1)`, organizationID); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	other := *store
	other.organizationID = organizationID
	return &other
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
