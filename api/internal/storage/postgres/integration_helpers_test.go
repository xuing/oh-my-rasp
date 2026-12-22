package postgres

import (
	"database/sql"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrationstest"
)

const integrationAdminPassword = "postgres-test-admin-password"

// openStore is a store on an installation of the test's own, with its bootstrap
// administrator signed in.
func openStore(t *testing.T) (*Store, storetest.Actor) {
	t.Helper()
	return openStoreAt(t, time.Now)
}

// openStoreAt is openStore with the store's clock.
func openStoreAt(t *testing.T, now func() time.Time) (*Store, storetest.Actor) {
	t.Helper()
	return seedStore(t, migrationstest.Open(t), now, integrationAdminPassword)
}

// seedStore seeds a migrated database and signs its bootstrap administrator in.
func seedStore(t *testing.T, db *sql.DB, now func() time.Time, adminPassword string) (*Store, storetest.Actor) {
	t.Helper()
	store := must(NewStore(db, now).WithBootstrapAdmin("admin@ohmyrasp.local", adminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", adminPassword)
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
