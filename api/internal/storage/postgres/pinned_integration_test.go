package postgres

import (
	"database/sql"
	"testing"
	"time"
)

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

// seededScratchSchema migrates and seeds a fresh schema and returns its DSN
// with the bootstrap admin's user id, for tests that lock whole tables and so
// cannot share the integration database's own schema.
func seededScratchSchema(t *testing.T) (dsn string, adminID string) {
	t.Helper()
	db, dsn := openScratchSchema(t, true)
	store := must(NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	session, _, err := store.Login(t.Context(), "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	return dsn, session.UserID
}
