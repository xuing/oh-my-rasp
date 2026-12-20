package postgres

import (
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

const integrationAdminPassword = "postgres-test-admin-password"

// connectionStrings remembers the DSN (with its schema) each integration
// database handle was opened with, so a test can open a connection of its own
// to the same database.
var connectionStrings sync.Map // *sql.DB -> string

// openSeededStore connects to the shared integration database, migrates and
// seeds it, and returns the store with the bootstrap administrator signed in.
// The database persists across runs, so tests must use fresh names.
func openSeededStore(t *testing.T) (*Store, storetest.Actor) {
	t.Helper()
	dsn := testenv.Require(t, testenv.PostgresDSN)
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
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
}

// openScratchDB migrates a fresh schema of the integration database and drops
// it when the test ends, for tests that need an uninitialized installation or
// delete records other tests rely on.
func openScratchDB(t *testing.T) *sql.DB {
	t.Helper()
	db, _ := openScratchSchema(t, true)
	return db
}

// openScratchSchema opens a schema of its own on the test database, migrated
// when migrate is set, and returns the DSN that reaches it.
func openScratchSchema(t *testing.T, migrate bool) (*sql.DB, string) {
	t.Helper()
	db, scratchDSN := pgtest.Schema(t, migrations.PostgresMigrationLockID)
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
