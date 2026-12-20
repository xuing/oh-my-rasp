// Package postgrestest opens the store for the tests of the packages that use
// it: a migrated, seeded installation in a schema of its own.
package postgrestest

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	"github.com/ohmyrasp/control-plane/internal/storage/postgres"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// What Open seeds: the bootstrap administrator's credentials and the agent
// secret of the seed application (app_default, with environment env_default).
const (
	AdminEmail        = "admin@ohmyrasp.local"
	AdminPassword     = "change-me"
	ApplicationSecret = "dev-app-secret"
)

// Open returns a store on a fresh installation that reads the time from now
// (time.Now when nil). The schema is dropped when the test ends.
func Open(t testing.TB, now func() time.Time) *postgres.Store {
	t.Helper()
	store, _ := OpenDB(t, now)
	return store
}

// OpenDB is Open that also returns the database handle the store uses, for
// tests that change what the store keeps behind its back.
func OpenDB(t testing.TB, now func() time.Time) (*postgres.Store, *sql.DB) {
	t.Helper()
	db, _ := pgtest.Schema(t, migrations.PostgresMigrationLockID)
	if err := migrations.Apply(t.Context(), db, migrations.Postgres); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	store, err := postgres.NewStore(db, now).WithBootstrapAdmin(AdminEmail, AdminPassword, "Default Admin")
	if err != nil {
		t.Fatalf("bootstrap administrator: %v", err)
	}
	if err := store.WithBootstrapApplicationSecret(ApplicationSecret).EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, db
}

// AdminContext signs the bootstrap administrator in and returns ctx as the
// edge hands it to the store for a request of theirs.
func AdminContext(t testing.TB, store *postgres.Store, ctx context.Context) context.Context {
	t.Helper()
	session, user, err := store.Login(ctx, AdminEmail, AdminPassword)
	if err != nil {
		t.Fatalf("sign the administrator in: %v", err)
	}
	ctx = control.WithAuthorization(ctx, control.Authorization{SessionToken: session.Token, User: user})
	return tenancy.WithScope(ctx, user.EntitlementScope())
}
