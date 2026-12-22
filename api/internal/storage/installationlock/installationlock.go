// Package installationlock is the one lock every writer of an installation takes.
//
// The store's write door takes it for each transaction: a console change
// exclusively, agents and workers shared. The migrator holds it exclusively
// for a whole upgrade, so a migration never runs beside a transaction that
// writes and none lands in a schema that is changing under it. A preflight
// holds it shared, so what it reads is not changing either.
package installationlock

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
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

// LimitWait bounds every wait for a lock, this one or a row's, until tx ends.
// PostgreSQL ends the wait itself: a wait that only the client gave up on
// would stay in the queue and hold up everyone behind it.
func LimitWait(ctx context.Context, tx executor, wait time.Duration) error {
	_, err := tx.ExecContext(ctx, `SELECT set_config('lock_timeout', $1, true)`, fmt.Sprintf("%dms", wait.Milliseconds()))
	return err
}

// TimedOut reports whether err is a lock wait that reached its limit.
func TimedOut(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// Hold takes the lock alone for the session of conn, across its
// transactions, waiting at most wait for every transaction that holds it to
// end, and returns the release. A session that ends releases it too. Nothing
// after the lock is taken is bounded by wait.
func Hold(ctx context.Context, conn *sql.Conn, wait time.Duration) (release func(), err error) {
	return hold(ctx, conn, wait, `SELECT pg_advisory_lock($1, $2)`, `SELECT pg_advisory_unlock($1, $2)`)
}

// HoldShared is Hold beside other shared holders.
func HoldShared(ctx context.Context, conn *sql.Conn, wait time.Duration) (release func(), err error) {
	return hold(ctx, conn, wait, `SELECT pg_advisory_lock_shared($1, $2)`, `SELECT pg_advisory_unlock_shared($1, $2)`)
}

func hold(ctx context.Context, conn *sql.Conn, wait time.Duration, lock, unlock string) (release func(), err error) {
	// The key is read once: the release must name the lock that was taken
	// whatever the session's search_path has become.
	var key int32
	if err := conn.QueryRowContext(ctx, `SELECT hashtext(current_schema())`).Scan(&key); err != nil {
		return nil, fmt.Errorf("name the installation lock: %w", err)
	}
	// The transaction bounds the wait; the lock is the session's and outlives it.
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("take the installation lock: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := LimitWait(ctx, tx, wait); err != nil {
		return nil, fmt.Errorf("take the installation lock: %w", err)
	}
	if _, err := tx.ExecContext(ctx, lock, lockClass, key); err != nil {
		if TimedOut(err) {
			return nil, fmt.Errorf("another upgrade, or a write of the API, has held the installation lock for %s; run this again once it is done: %w", wait, err)
		}
		return nil, fmt.Errorf("take the installation lock: %w", err)
	}
	release = func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(ctx, unlock, lockClass, key)
	}
	if err := tx.Commit(); err != nil {
		release()
		return nil, fmt.Errorf("take the installation lock: %w", err)
	}
	return release, nil
}
