package postgres

import (
	"database/sql"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
)

// eventReplicas are API replicas on one database, with an administrator and an
// application whose agent reports events. The database's clock is the one
// clock they share.
type eventReplicas struct {
	plain   *Store
	admin   storetest.Actor
	fixture eventFixture
}

func openEventReplicas(t *testing.T) *eventReplicas {
	t.Helper()
	plain, admin := openStore(t)
	return &eventReplicas{plain: plain, admin: admin, fixture: newEventFixture(t, plain, admin)}
}

// named opens a replica on a connection pool of its own whose backends carry
// name as their application_name, so a test can tell which of its operations
// waits for which lock.
func (r *eventReplicas) named(t *testing.T, name string) *Store {
	t.Helper()
	return NewStore(pgtest.Reopen(t, r.plain.db, "application_name="+name), time.Now)
}

// recycled ingests events and moves them to the recycle bin.
func (r *eventReplicas) recycled(t *testing.T, count int) []string {
	t.Helper()
	ids := make([]string, count)
	for i := range ids {
		ids[i] = r.fixture.ingest(t, r.plain, "event")
	}
	if changed, err := r.plain.DeleteEvents(r.admin.In(t.Context()), ids); err != nil || len(changed) != count {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	return ids
}

func (r *eventReplicas) eventRow(t *testing.T, id string) (message string, purged bool) {
	t.Helper()
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT message, purged_at IS NOT NULL FROM event_ingest_outbox WHERE id = $1`, id).Scan(&message, &purged); err != nil {
		t.Fatalf("event %s: %v", id, err)
	}
	return message, purged
}

// eventAsync is an operation running on a goroutine of its own.
type eventAsync chan error

func inBackground(operation func() error) eventAsync {
	done := make(eventAsync, 1)
	go func() { done <- operation() }()
	return done
}

func (a eventAsync) finished() (error, bool) {
	select {
	case err := <-a:
		a <- err
		return err, true
	default:
		return nil, false
	}
}

func (a eventAsync) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-a:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("the operation did not finish after every lock it waited for was released")
		return nil
	}
}

// eventLockHolder is an open transaction on a connection of its own whose
// uncommitted rows other statements can be observed waiting for.
type eventLockHolder struct {
	tx  *sql.Tx
	pid int
}

func beginEventLockHolder(t *testing.T, db *sql.DB) *eventLockHolder {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rollback(tx) })
	holder := &eventLockHolder{tx: tx}
	if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&holder.pid); err != nil {
		t.Fatal(err)
	}
	return holder
}

// awaitAnyWait returns once every named replica has a backend waiting for a
// lock, whoever holds it.
func awaitAnyWait(t *testing.T, db *sql.DB, names []string, operations ...eventAsync) {
	t.Helper()
	awaitCondition(t, db, operations, func() (bool, string) {
		for _, name := range names {
			var waiting int
			if err := db.QueryRowContext(t.Context(), `
				SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND cardinality(pg_blocking_pids(pid)) > 0
			`, name).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting == 0 {
				return false, name + " is not waiting for a lock"
			}
		}
		return true, ""
	})
}

func awaitCondition(t *testing.T, db *sql.DB, operations []eventAsync, met func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		for _, operation := range operations {
			if err, done := operation.finished(); done {
				t.Fatalf("an operation returned (%v) without waiting for the lock", err)
			}
		}
		ok, why := met()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(why)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
