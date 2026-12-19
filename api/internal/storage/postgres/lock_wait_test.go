package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"runtime"
	"testing"
	"time"
)

// pending starts work that is expected to wait on a row lock and reports its
// outcome on the returned channel.
func pending(work func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- work() }()
	return done
}

// worker is the store on a connection of its own, so that a wait Postgres
// reports can be attributed to the work this store runs and to nothing else.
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
	w := worker{Store: &own}
	if err := db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&w.pid); err != nil {
		t.Fatal(err)
	}
	return w
}

// heldLock is an open transaction holding a lock the test took, with the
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
	if _, err := tx.ExecContext(t.Context(), lock, args...); err != nil {
		t.Fatalf("take lock: %v", err)
	}
	return held
}

// requireBlocked waits until Postgres itself reports the worker's own backend
// queued behind the held lock, so neither a goroutine that has not run yet nor
// another session waiting on the same holder can pass for it, and then checks
// that the work has not finished. Row-lock waiters queue behind each other, so
// the worker counts as blocked by the holder when the holder is anywhere in its
// chain of blockers. Its monitoring queries are bounded, so a stalled one fails
// the test instead of hanging it.
func requireBlocked(t *testing.T, store *Store, what string, holder heldLock, w worker, done chan error) {
	t.Helper()
	requireBlockedWithin(t, 10*time.Second, store, what, holder, w, done)
}

func requireBlockedWithin(t testing.TB, within time.Duration, store *Store, what string, holder heldLock, w worker, done chan error) {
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
		case err := <-done:
			t.Fatalf("%s must wait for the lock, but finished with %v", what, err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never waited for the lock", what)
		}
	}
	select {
	case err := <-done:
		t.Fatalf("%s must wait for the lock, but finished with %v", what, err)
	default:
	}
}

func requireFinished(t *testing.T, what string, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never finished after the lock was released", what)
		return nil
	}
}

// requireRowFree fails unless another transaction can lock the row of table
// at once and finds it: the work waiting elsewhere must not have taken it yet.
func requireRowFree(t *testing.T, store *Store, table string, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var found int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE id = $1 FOR UPDATE NOWAIT`, id).Scan(&found); err != nil {
		t.Fatalf("the %s row %s must still be free to lock: %v", table, id, err)
	}
}

// A wait that belongs to another session does not count as the worker's: a
// session queued behind the same holder must not make a worker that has not
// started look blocked.
func TestRequireBlockedAttributesTheWaitToTheWorker(t *testing.T) {
	store, admin := openScratchStore(t)
	bystander, idle := newWorker(t, store), newWorker(t, store)
	holder := beginLocked(t, store, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, admin.UserID)
	t.Cleanup(func() { _ = holder.tx.Rollback() }) // before the workers' pools close
	waiting := pending(func() error {
		_, err := bystander.db.ExecContext(t.Context(), `SELECT 1 FROM users WHERE id = $1 FOR SHARE`, admin.UserID)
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
