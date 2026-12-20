package postgres

import (
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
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
	return openTracedStore(t, nil)
}

// openTracedStore is openSeededStore with tracer shown every query the store
// sends, its arguments as the store gives them, before Postgres sees it.
func openTracedStore(t *testing.T, tracer pgx.QueryTracer) (*Store, storetest.Actor) {
	t.Helper()
	dsn := testenv.Require(t, testenv.PostgresDSN)
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse the postgres DSN: %v", err)
	}
	config.Tracer = tracer
	db := stdlib.OpenDB(*config)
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

func rollback(tx *sql.Tx) {
	_ = tx.Rollback()
}
