// Package pgtest holds setup shared by the PostgreSQL integration tests of
// several packages that run concurrently against one database.
package pgtest

import (
	"context"
	"database/sql"
	"fmt"
)

// EnsureCitext installs the citext extension in the public schema. Scratch
// schemas put public second in their search_path, so the first migration to run
// in one would otherwise install the extension into that schema, where other
// packages cannot resolve CITEXT and where dropping the schema removes it.
// lockID is the migration advisory lock, which serializes this with every
// migration run on the same database.
func EnsureCitext(ctx context.Context, db *sql.DB, lockID int64) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return fmt.Errorf("acquire advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockID)
	}()
	if _, err := conn.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS citext SCHEMA public`); err != nil {
		return fmt.Errorf("install citext in public: %w", err)
	}
	return nil
}
