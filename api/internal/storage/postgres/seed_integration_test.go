package postgres

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/migrationstest"
)

func countRows(t *testing.T, store *Store, query string, args ...any) int {
	t.Helper()
	var count int
	if err := store.db.QueryRowContext(t.Context(), query, args...).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return count
}

func TestPostgresSeedsTheInstallationOnlyOnce(t *testing.T) {
	db := migrationstest.Open(t)
	ctx := t.Context()
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
	if n := countRows(t, store, `SELECT count(*) FROM applications WHERE id = $1 AND deleted_at IS NULL`, defaultAppID); n != 1 {
		t.Fatalf("expected the default application, found %d", n)
	}
	if n := countRows(t, store, `SELECT count(*) FROM alert_rules`); n != 0 {
		t.Fatalf("a fresh installation has no alert rules, found %d", n)
	}
	if _, err := db.ExecContext(ctx, `UPDATE applications SET deleted_at = now() WHERE id = $1`, defaultAppID); err != nil {
		t.Fatalf("delete default application: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, defaultAdminID); err != nil {
		t.Fatalf("delete bootstrap admin: %v", err)
	}

	restarted := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", "a-different-password", "Default Admin"))
	if err := restarted.EnsureSeedData(ctx); err != nil {
		t.Fatalf("seed on restart: %v", err)
	}
	if n := countRows(t, restarted, `SELECT count(*) FROM users`); n != 0 {
		t.Fatalf("a deleted bootstrap admin must stay deleted, found %d users", n)
	}
	if n := countRows(t, restarted, `SELECT count(*) FROM applications WHERE id = $1 AND deleted_at IS NULL`, defaultAppID); n != 0 {
		t.Fatal("a deleted default application must stay deleted")
	}
}

func TestPostgresNeedsTheBootstrapPasswordOnlyToInitialize(t *testing.T) {
	db := migrationstest.Open(t)
	ctx := t.Context()
	if err := NewStore(db, time.Now).EnsureSeedData(ctx); err == nil {
		t.Fatal("initializing without a bootstrap admin password must fail")
	}
	if err := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")).EnsureSeedData(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := NewStore(db, time.Now).EnsureSeedData(ctx); err != nil {
		t.Fatalf("an initialized database starts without the password: %v", err)
	}
}

func TestPostgresConcurrentFirstStartsSeedOnce(t *testing.T) {
	db := migrationstest.Open(t)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			errs[i] = must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")).EnsureSeedData(t.Context())
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
	}
	store := NewStore(db, time.Now)
	if n := countRows(t, store, `SELECT count(*) FROM users`); n != 1 {
		t.Fatalf("expected one bootstrap admin, found %d", n)
	}
}

func TestPostgresUpgradedInstallationWithoutUsersDoesNotSeedAdmin(t *testing.T) {
	db := migrationstest.Open(t)
	ctx := t.Context()
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Rebuild the state of an installation that predates the marker: data
	// exists, every user was deleted, and no marker row was recorded yet.
	if _, err := db.ExecContext(ctx, `DELETE FROM users; DELETE FROM installation_state`); err != nil {
		t.Fatalf("prepare pre-marker installation: %v", err)
	}
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(m migrations.Migration) bool { return strings.HasSuffix(m.Name, "_record_installation_initialization.sql") })
	if i < 0 {
		t.Fatal("installation marker migration not found")
	}
	// The marker migration reads organizations and system_settings, which
	// later migrations retired; it ran before them on a real installation.
	if _, err := db.ExecContext(ctx, `CREATE TABLE organizations (id TEXT PRIMARY KEY); CREATE TABLE system_settings (key TEXT PRIMARY KEY)`); err != nil {
		t.Fatalf("restore the tables the marker migration reads: %v", err)
	}
	if _, err := db.ExecContext(ctx, all[i].SQL); err != nil {
		t.Fatalf("run the marker migration: %v", err)
	}

	if err := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")).EnsureSeedData(ctx); err != nil {
		t.Fatalf("start the upgraded installation: %v", err)
	}
	if n := countRows(t, store, `SELECT count(*) FROM users`); n != 0 {
		t.Fatalf("an installation with data but no users must not get a bootstrap admin, found %d users", n)
	}
}
