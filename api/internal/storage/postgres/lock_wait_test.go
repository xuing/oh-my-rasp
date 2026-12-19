package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

// pending starts work that is expected to wait on a lock and reports its
// outcome on the returned channel.
func pending[T any](work func() (T, error)) chan outcome[T] {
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

// heldLock is an open transaction holding locks the test took, with the
// backend id other sessions' waits are attributed to.
type heldLock struct {
	tx  *sql.Tx
	pid int
}

func beginLocked(t *testing.T, store *Store, statements ...string) heldLock {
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
	for _, statement := range statements {
		if _, err := tx.ExecContext(t.Context(), statement); err != nil {
			t.Fatalf("hold %q: %v", statement, err)
		}
	}
	return held
}

// release commits what the holder did and lets the waiters go on.
func (h heldLock) release(t *testing.T) {
	t.Helper()
	if err := h.tx.Commit(); err != nil {
		t.Fatalf("release: %v", err)
	}
}

// requireBlocked waits until Postgres itself reports the worker's own backend
// queued behind the held lock, so a goroutine that has not run yet cannot pass
// for a waiting one, and then checks the work has not finished. Row-lock
// waiters queue behind each other, so the holder counts when it is anywhere in
// the worker's chain of blockers.
func requireBlocked[T any](t *testing.T, store *Store, what string, holder heldLock, w worker, done chan outcome[T]) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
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
			t.Fatalf("%s must wait for the lock, but finished with %v", what, got.err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never waited for the lock", what)
		}
	}
	select {
	case got := <-done:
		t.Fatalf("%s must wait for the lock, but finished with %v", what, got.err)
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

func requireFinished[T any](t *testing.T, what string, done chan outcome[T]) outcome[T] {
	t.Helper()
	select {
	case got := <-done:
		return got
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never finished after the lock was released", what)
		return outcome[T]{}
	}
}
