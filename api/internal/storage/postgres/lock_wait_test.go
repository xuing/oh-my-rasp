package postgres

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// pending is an operation running on its own goroutine.
type pending struct{ done chan error }

func start(operation func() error) *pending {
	p := &pending{done: make(chan error, 1)}
	go func() { p.done <- operation() }()
	return p
}

// finished reports the result if the operation has returned.
func (p *pending) finished() (error, bool) {
	select {
	case err := <-p.done:
		p.done <- err
		return err, true
	default:
		return nil, false
	}
}

func (p *pending) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-p.done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("the operation did not finish after every lock it waited for was released")
		return nil
	}
}

// holder is an open transaction on a connection of its own, whose backend
// other statements can be observed waiting for.
type holder struct {
	*sql.Tx
	pid int
}

func beginHolder(t *testing.T, store *Store) holder {
	t.Helper()
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollback(tx) })
	h := holder{Tx: tx}
	if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&h.pid); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h holder) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := h.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// waitForBlocked returns the backend that waits for a lock the backend holder
// holds, once PostgreSQL reports one, so a test releases the lock only after
// the operation under test has reached it. It fails if one of the operations
// returns first: it never waited.
func waitForBlocked(t *testing.T, store *Store, holderPID int, operations ...*pending) int {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		for _, operation := range operations {
			if err, done := operation.finished(); done {
				t.Fatalf("an operation returned (%v) without waiting for the lock held by backend %d", err, holderPID)
			}
		}
		var waiter int
		err := store.db.QueryRowContext(t.Context(), `
			SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) LIMIT 1
		`, holderPID).Scan(&waiter)
		if err == nil {
			return waiter
		}
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("no backend waited for a lock held by backend %d", holderPID)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
