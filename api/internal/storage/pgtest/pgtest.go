// Package pgtest holds setup shared by the PostgreSQL integration tests of
// several packages that run concurrently against one database.
package pgtest

import (
	"context"
	"database/sql"
	"fmt"
)

// citextLock serializes EnsureCitext across the packages that share the test
// database: installing an extension is not safe to do twice at once.
const citextLock int64 = 0x6f6d725f63697478

// EnsureCitext installs the citext extension in the public schema. Scratch
// schemas put public second in their search_path, so the first migration to run
// in one would otherwise install the extension into that schema, where other
// packages cannot resolve CITEXT and where dropping the schema removes it.
func EnsureCitext(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, citextLock); err != nil {
		return fmt.Errorf("acquire advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, citextLock)
	}()
	if _, err := conn.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS citext SCHEMA public`); err != nil {
		return fmt.Errorf("install citext in public: %w", err)
	}
	// IF NOT EXISTS leaves an extension that is already installed where it is.
	var schema string
	if err := conn.QueryRowContext(ctx, `
		SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
		WHERE e.extname = 'citext'`).Scan(&schema); err != nil {
		return fmt.Errorf("find the schema of the citext extension: %w", err)
	}
	if schema != "public" {
		return fmt.Errorf("citext is installed in schema %q, not public, so scratch schemas cannot resolve CITEXT: "+
			"run DROP EXTENSION citext CASCADE in this scratch database (a leftover of an earlier run that created it inside a scratch schema) and rerun", schema)
	}
	return nil
}
