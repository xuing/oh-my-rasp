// Package installationlock is the one lock every writer of an installation takes.
//
// The store's write door takes it for each transaction: a console change
// exclusively, agents and workers shared. The migrator holds it exclusively
// for a whole upgrade, so a migration never runs beside a write and a write
// never lands in a schema that is changing under it.
package installationlock

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// lockClass is the advisory lock class of the installation lock. The key
// within it is the schema the installation lives in, so two installations in
// one database do not wait on each other.
const lockClass = 0x6f6d72

type executor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Shared takes the lock beside other shared holders until tx ends.
func Shared(ctx context.Context, tx executor) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1, hashtext(current_schema()))`, lockClass)
	return err
}

// Exclusive takes the lock alone until tx ends.
func Exclusive(ctx context.Context, tx executor) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))`, lockClass)
	return err
}

// Hold takes the lock alone for the session of conn, across its
// transactions, waiting for every transaction that holds it to end, and
// returns the release. A session that ends releases it too.
func Hold(ctx context.Context, conn *sql.Conn) (release func(), err error) {
	// The key is read once: the release must name the lock that was taken
	// whatever the session's search_path has become.
	var key int32
	if err := conn.QueryRowContext(ctx, `SELECT hashtext(current_schema())`).Scan(&key); err != nil {
		return nil, fmt.Errorf("name the installation lock: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1, $2)`, lockClass, key); err != nil {
		return nil, fmt.Errorf("take the installation lock: %w", err)
	}
	return func() {
		unlock, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(unlock, `SELECT pg_advisory_unlock($1, $2)`, lockClass, key)
	}, nil
}
