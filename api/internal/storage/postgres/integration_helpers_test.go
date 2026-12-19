package postgres

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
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
