package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/entitlements"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Every transaction of the store begins in this file, through transact (or
// within, which also returns a value), in one of the modes below. Nothing else
// touches the database handle: door_lint_test.go fails the build of anything
// that does.
//
// Writes coordinate through one lock, the installation lock. A console change
// holds it exclusively, so it sees every earlier change committed and nothing
// changes underneath it: uniqueness, the last administrator and "is this
// application still live" are plain reads. Agents and workers hold it shared:
// they run beside each other and never beside a console change. What two
// shared holders can both write (an agent's row, an event, a delivery) they
// write with one statement that is idempotent and takes its rows in key order.

// mode is how a transaction begins and what it confirms before the caller's
// statements run.
type mode struct {
	name string
	// snapshot transactions are repeatable read and read only.
	snapshot bool
	lock     installationLock
	// admit runs once the lock is held and returns the context the caller's
	// statements run with.
	admit func(s *Store, ctx context.Context, tx *sql.Tx) (context.Context, error)
}

type installationLock int

const (
	unlocked installationLock = iota
	shared
	exclusive
)

var (
	// read is one snapshot for an answer assembled from several statements.
	read = mode{name: "read", snapshot: true}

	// console is a signed-in user's change. Under the exclusive lock it reads
	// the session again and asks the request's own rule whether the account,
	// as it is now, may still make it (control.Authorization). The caller's
	// statements see that account (control.Caller) and its scope
	// (tenancy.FromContext).
	console = mode{name: "console", lock: exclusive, admit: (*Store).admitConsole}

	// signIn establishes what console confirms: it creates or ends a session.
	// The password is checked before the lock, where the slow hash does not
	// hold everyone up, and the caller confirms inside that the hash it
	// checked is still the stored one.
	signIn = mode{name: "sign-in", lock: exclusive}

	// agent is a write an agent or daemon makes. Under the shared lock it
	// confirms the secret version the request authenticated with is still the
	// application's, so nothing admitted before a rotation writes after it.
	agent = mode{name: "agent", lock: shared, admit: (*Store).admitAgent}
)

// Maintenance jobs: work no request authorizes. Each names the lock it needs.
// A job that claims or completes work a console change can withdraw (a
// delivery of a rule being disabled, an event of an application being
// deleted) holds the lock shared; one that rewrites what everyone reads holds
// it exclusively.
var (
	seedJob            = maintenance("seed", exclusive)
	keyAgentsJob       = maintenance("key agents", exclusive)
	alertDeliveryJob   = maintenance("alert delivery", shared)
	eventProjectionJob = maintenance("event projection", shared)
)

func maintenance(job string, lock installationLock) mode {
	return mode{name: "maintenance: " + job, lock: lock}
}

// installationLockClass is the advisory lock class of the installation lock.
// The key within it is the schema the installation lives in, so two
// installations in one database do not wait on each other.
const installationLockClass = 0x6f6d72

// defaultLockWait bounds every lock wait of a write. A request that cannot
// get its turn in time answers "unavailable" instead of holding a connection.
const defaultLockWait = 5 * time.Second

const (
	lockNotAvailable = "55P03"
	deadlockDetected = "40P01"
)

// transact runs fn in a transaction of the mode and commits when fn returns
// nil. fn's context is the one the mode admitted.
func (s *Store) transact(ctx context.Context, m mode, fn func(ctx context.Context, tx *sql.Tx) error) error {
	_, err := within(ctx, s, m, func(ctx context.Context, tx *sql.Tx) (struct{}, error) {
		return struct{}{}, fn(ctx, tx)
	})
	return err
}

// within is transact for a transaction that produces a value.
func within[T any](ctx context.Context, s *Store, m mode, fn func(ctx context.Context, tx *sql.Tx) (T, error)) (T, error) {
	var zero T
	if s.db == nil {
		return zero, errors.New("database is required")
	}
	var options *sql.TxOptions
	if m.snapshot {
		options = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := s.db.BeginTx(ctx, options)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback() }()
	if m.lock != unlocked {
		if err := s.lockInstallation(ctx, tx, m.lock); err != nil {
			return zero, busy(err)
		}
	}
	if m.admit != nil {
		if ctx, err = m.admit(s, ctx, tx); err != nil {
			return zero, err
		}
	}
	value, err := fn(ctx, tx)
	if err != nil {
		return zero, busy(err)
	}
	if err := tx.Commit(); err != nil {
		return zero, busy(err)
	}
	return value, nil
}

// lockInstallation sets the lock wait first, so the installation lock itself
// and every row lock after it are bounded by it.
func (s *Store) lockInstallation(ctx context.Context, tx *sql.Tx, lock installationLock) error {
	wait := s.lockWait
	if wait <= 0 {
		wait = defaultLockWait
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('lock_timeout', $1, true)`, fmt.Sprintf("%dms", wait.Milliseconds())); err != nil {
		return err
	}
	statement := `SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))`
	if lock == shared {
		statement = `SELECT pg_advisory_xact_lock_shared($1, hashtext(current_schema()))`
	}
	_, err := tx.ExecContext(ctx, statement, installationLockClass)
	return err
}

// busy turns a lock wait that ran out, or a deadlock PostgreSQL broke, into
// the answer a client retries.
func busy(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == lockNotAvailable || pgErr.Code == deadlockDetected) {
		return fmt.Errorf("%w: another change is in progress", control.ErrUnavailable)
	}
	return err
}

// sessionUser selects the enabled user of a live session by its token hash.
const sessionUser = `
	SELECT ` + entitlements.UserColumns + `
	FROM sessions s
	JOIN users u ON u.id = s.user_id
	WHERE s.token_hash = $1
		AND s.revoked_at IS NULL
		AND s.expires_at > $2
		AND u.disabled_at IS NULL`

func (s *Store) admitConsole(ctx context.Context, tx *sql.Tx) (context.Context, error) {
	authorization, ok := control.AuthorizationFrom(ctx)
	if !ok {
		return nil, control.ErrUnauthorized
	}
	user, err := entitlements.ScanUser(tx.QueryRowContext(ctx, sessionUser, hashSecret(authorization.SessionToken), s.now().UTC()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, control.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	ctx = tenancy.WithScope(ctx, user.EntitlementScope())
	if authorization.Allows != nil {
		owners := func(ctx context.Context, kind control.ResourceKind, ids []string) (map[string]string, error) {
			return resourceOwners(ctx, tx, kind, ids)
		}
		if err := authorization.Allows(ctx, user, owners); err != nil {
			return nil, err
		}
	}
	authorization.User = user
	return control.WithAuthorization(ctx, authorization), nil
}

func (s *Store) admitAgent(ctx context.Context, tx *sql.Tx) (context.Context, error) {
	credential, ok := control.AgentCredentialFrom(ctx)
	if !ok {
		return nil, control.ErrUnauthorized
	}
	current, err := rowExists(ctx, tx, `
		SELECT 1 FROM applications WHERE id = $1 AND secret_version = $2 AND deleted_at IS NULL
	`, credential.ApplicationID, credential.SecretVersion)
	if err != nil {
		return nil, err
	}
	if !current {
		return nil, control.ErrUnauthorized
	}
	return ctx, nil
}

// alone runs fn while this replica holds the session advisory lock of class
// for its installation, and reports false without running it when another
// replica holds it: for a job one replica does at a time and that spans
// several transactions. The lock lives on a connection of its own, which
// runs nothing else, for as long as fn does.
func (s *Store) alone(ctx context.Context, class int32, fn func() error) (bool, error) {
	if s.db == nil {
		return false, errors.New("database is required")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	var locked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1, hashtext(current_schema()))`, class).Scan(&locked); err != nil || !locked {
		return false, err
	}
	defer func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1, hashtext(current_schema()))`, class)
	}()
	return true, fn()
}

// reader runs statements that read. It has no way to execute a write.
type reader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// one is for an answer that is a single statement, which is its own snapshot
// and needs no transaction. It reads only: the lint refuses a statement that
// modifies data anywhere no transaction is in reach.
func (s *Store) one() reader { return s.db }

// ping reports whether the database answers.
func (s *Store) ping(ctx context.Context) error {
	if s.db == nil {
		return nil
	}
	return s.db.PingContext(ctx)
}
