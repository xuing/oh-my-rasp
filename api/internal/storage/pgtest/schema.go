package pgtest

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

// Schema creates an empty schema of its own on the test database and drops it
// when the test ends. It returns a handle whose connections resolve names in
// that schema, and the DSN that reaches it. Each schema is one installation:
// tests in it see no other test's records and wait on no other test's locks.
// lockID is the migration advisory lock (see EnsureCitext).
func Schema(t testing.TB, lockID int64) (*sql.DB, string) {
	t.Helper()
	dsn := testenv.Require(t, testenv.PostgresDSN)
	owner, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	if err := EnsureCitext(t.Context(), owner, lockID); err != nil {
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
	t.Cleanup(func() { _ = db.Close() })
	return db, scratchDSN
}
