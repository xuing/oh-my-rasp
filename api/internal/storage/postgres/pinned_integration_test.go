package postgres

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// pinnedStore is a Store on a database handle of its own that holds one
// connection, so the test knows which backend runs its statements and can
// ask Postgres what that backend waits for.
type pinnedStore struct {
	*Store
	db  *sql.DB
	pid int
}

func openPinnedStore(t *testing.T, dsn string) pinnedStore {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	t.Cleanup(func() { _ = db.Close() })
	var pid int
	if err := db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pinnedStore{Store: NewStore(db, time.Now), db: db, pid: pid}
}

// blockers lists the backends the backend pid waits for.
func blockers(t *testing.T, db *sql.DB, pid int) []int {
	t.Helper()
	var ids []int
	rows, err := db.QueryContext(t.Context(), `SELECT unnest(pg_blocking_pids($1))`, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}

// waitUntilBlocked returns once Postgres reports that backend waiter waits
// for backend holder, and fails when it never does or waits for others only.
func waitUntilBlocked(t *testing.T, db *sql.DB, waiter, holder int) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(2 * time.Millisecond)
	defer poll.Stop()
	for {
		if slices.Contains(blockers(t, db, waiter), holder) {
			return
		}
		select {
		case <-poll.C:
		case <-deadline.C:
			t.Fatalf("backend %d never waited for backend %d (it waits for %v)", waiter, holder, blockers(t, db, waiter))
		}
	}
}

// seededScratchSchema migrates and seeds a fresh schema and returns its DSN
// with the bootstrap admin's user id, for tests that lock whole tables and so
// cannot share the integration database's own schema.
func seededScratchSchema(t *testing.T) (dsn string, adminID string) {
	t.Helper()
	dsn = emptyScratchSchema(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrations.Apply(t.Context(), db, migrations.Postgres); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	store := NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	session, _, err := store.Login(t.Context(), "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	return dsn, session.UserID
}
