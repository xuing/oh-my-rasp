package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/installationlock"
)

// pending starts work that is expected to wait on a lock and reports its
// error on the returned channel.
func pending(work func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- work() }()
	return done
}

// pendingValue is pending for work that also returns a value.
func pendingValue[T any](work func() (T, error)) chan outcome[T] {
	done := make(chan outcome[T], 1)
	go func() {
		value, err := work()
		done <- outcome[T]{value, err}
	}()
	return done
}

type outcome[T any] struct {
	value T
	err   error
}

// String is the outcome's error, which is what a failure reports.
func (o outcome[T]) String() string { return fmt.Sprint(o.err) }

// worker is the store on a connection of its own, so that a wait Postgres
// reports can be attributed to the work this store runs and to nothing else.
// A test parks a worker behind a lock it holds for as long as it takes to
// prove the worker queued, so a worker waits for its turn far longer than the
// store a client reaches: what it proves is the order, never the wait.
type worker struct {
	*Store
	pid int
}

func newWorker(t *testing.T, store *Store) worker {
	t.Helper()
	dsn, ok := connectionStrings.Load(store.db)
	if !ok {
		t.Fatal("the store was not opened by an integration helper")
	}
	db, err := sql.Open("pgx", dsn.(string))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	own := *store
	own.db = db
	own.lockWait = time.Minute
	w := worker{Store: &own}
	if err := db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&w.pid); err != nil {
		t.Fatal(err)
	}
	return w
}

// heldLock is an open transaction holding locks the test took, with the
// backend id other sessions' waits are attributed to.
type heldLock struct {
	tx  *sql.Tx
	pid int
}

func beginLocked(t *testing.T, store *Store, lock string, args ...any) heldLock {
	t.Helper()
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	held := heldLock{tx: tx}
	if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&held.pid); err != nil {
		t.Fatal(err)
	}
	held.exec(t, lock, args...)
	return held
}

// holdInstallation takes the installation lock every console write and
// sign-in takes, so a test can park them behind it and change rows in the
// same transaction for them to find once it commits.
func holdInstallation(t *testing.T, store *Store) heldLock {
	t.Helper()
	held := beginLocked(t, store, `SELECT 1`)
	if err := installationlock.Exclusive(t.Context(), held.tx); err != nil {
		t.Fatalf("hold the installation lock: %v", err)
	}
	return held
}

// shareInstallation takes the installation lock the way agents and workers
// do, beside other shared holders.
func shareInstallation(t *testing.T, store *Store) heldLock {
	t.Helper()
	held := beginLocked(t, store, `SELECT 1`)
	if err := installationlock.Shared(t.Context(), held.tx); err != nil {
		t.Fatalf("share the installation lock: %v", err)
	}
	return held
}

// exec runs a statement inside the holder's transaction, so its locks and
// its uncommitted changes are held with the rest.
func (h heldLock) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := h.tx.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatalf("hold %q: %v", statement, err)
	}
}

// release commits what the holder did and lets the waiters go on.
func (h heldLock) release(t *testing.T) {
	t.Helper()
	if err := h.tx.Commit(); err != nil {
		t.Fatalf("release: %v", err)
	}
}

// requireBlocked waits until Postgres itself reports the worker's own backend
// queued behind the held lock, so neither a goroutine that has not run yet nor
// another session waiting on the same holder can pass for it, and then checks
// that the work has not finished. Row-lock waiters queue behind each other, so
// the worker counts as blocked by the holder when the holder is anywhere in its
// chain of blockers. Its monitoring queries are bounded, so a stalled one fails
// the test instead of hanging it.
func requireBlocked[R any](t *testing.T, store *Store, what string, holder heldLock, w worker, done chan R) {
	t.Helper()
	requireBlockedWithin(t, 10*time.Second, store, what, holder, w, done)
}

func requireBlockedWithin[R any](t testing.TB, within time.Duration, store *Store, what string, holder heldLock, w worker, done chan R) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		var waiting bool
		err := store.db.QueryRowContext(ctx, `
			WITH RECURSIVE blockers(pid) AS (
				SELECT blocker FROM unnest(pg_blocking_pids($1::int)) AS blocker
				UNION
				SELECT blocker FROM blockers, LATERAL unnest(pg_blocking_pids(blockers.pid)) AS blocker
			)
			SELECT EXISTS (SELECT 1 FROM blockers WHERE pid = $2::int)`, w.pid, holder.pid).Scan(&waiting)
		cancel()
		if err != nil {
			t.Fatalf("%s: ask Postgres whether backend %d waits for %d: %v", what, w.pid, holder.pid, err)
		}
		if waiting {
			break
		}
		select {
		case got := <-done:
			t.Fatalf("%s must wait for the lock, but finished with %v", what, got)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never waited for the lock", what)
		}
	}
	select {
	case got := <-done:
		t.Fatalf("%s must wait for the lock, but finished with %v", what, got)
	default:
	}
}

// requireWaitingIn checks the statement the worker's backend is waiting in,
// so a wait on some other lock, a foreign key check's for one, cannot pass
// for the lock the test is about.
func requireWaitingIn(t *testing.T, store *Store, what string, w worker, statement string) {
	t.Helper()
	var query, waitType string
	if err := store.db.QueryRowContext(t.Context(), `SELECT query, COALESCE(wait_event_type, '') FROM pg_stat_activity WHERE pid = $1`, w.pid).Scan(&query, &waitType); err != nil {
		t.Fatalf("%s: read backend %d: %v", what, w.pid, err)
	}
	if waitType != "Lock" || !strings.Contains(strings.Join(strings.Fields(query), " "), statement) {
		t.Fatalf("%s must wait in %q, waits (%s) in %q", what, statement, waitType, query)
	}
}

func requireFinished[R any](t *testing.T, what string, done chan R) R {
	t.Helper()
	select {
	case got := <-done:
		return got
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never finished after the lock was released", what)
		var none R
		return none
	}
}

// A wait that belongs to another session does not count as the worker's: a
// session queued behind the same holder must not make a worker that has not
// started look blocked.
func TestRequireBlockedAttributesTheWaitToTheWorker(t *testing.T) {
	store, admin := openScratchStore(t)
	bystander, idle := newWorker(t, store), newWorker(t, store)
	holder := beginLocked(t, store, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, admin.User.ID)
	t.Cleanup(func() { _ = holder.tx.Rollback() }) // before the workers' pools close
	waiting := pending(func() error {
		_, err := bystander.db.ExecContext(t.Context(), `SELECT 1 FROM users WHERE id = $1 FOR SHARE`, admin.User.ID)
		return err
	})
	requireBlocked(t, store, "the bystander", holder, bystander, waiting)

	failure := make(chan string, 1)
	go func() {
		recorder := &fatalRecorder{TB: t}
		defer func() { failure <- recorder.message }()
		requireBlockedWithin(recorder, 300*time.Millisecond, store, "the idle worker", holder, idle, make(chan error))
	}()
	if message := <-failure; message != "the idle worker never waited for the lock" {
		t.Fatalf("a worker that never queued must not pass for a blocked one, the helper reported %q", message)
	}

	if err := holder.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := requireFinished(t, "the bystander", waiting); err != nil {
		t.Fatal(err)
	}
}

// fatalRecorder lets a test observe the failure of a helper that would
// otherwise fail the test.
type fatalRecorder struct {
	testing.TB
	message string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.message = fmt.Sprintf(format, args...)
	runtime.Goexit()
}
