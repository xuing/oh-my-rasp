package postgres

import (
	"context"
	"database/sql"
	"errors"
	"iter"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// captureAnalytics stands in for ClickHouse: it holds each month as the
// last ReplaceEventMonth left it. during, when set, runs while a replacement
// is under way, after the month's events were read and before analytics holds
// them, so a test can commit a write in the middle of a rebuild.
type captureAnalytics struct {
	mu       sync.Mutex
	months   map[control.EventMonth][]control.ProjectedEvent
	replaced []control.EventMonth
	during   func(control.EventMonth)
	err      error
}

func (c *captureAnalytics) ReplaceEventMonth(_ context.Context, month control.EventMonth, events iter.Seq2[control.ProjectedEvent, error]) error {
	var held []control.ProjectedEvent
	for event, err := range events {
		if err != nil {
			return err
		}
		held = append(held, event)
	}
	c.mu.Lock()
	during, err := c.during, c.err
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if during != nil {
		during(month)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.months == nil {
		c.months = map[control.EventMonth][]control.ProjectedEvent{}
	}
	c.months[month] = held
	c.replaced = append(c.replaced, month)
	return nil
}

// count is how many events analytics holds of application.
func (c *captureAnalytics) count(application string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, events := range c.months {
		for _, event := range events {
			if event.ApplicationID == application {
				n++
			}
		}
	}
	return n
}

func (c *captureAnalytics) IngestDependency(context.Context, control.Dependency, string) error {
	return nil
}

func (c *captureAnalytics) Observability(context.Context, control.ObservabilityQuery) (control.ObservabilityReport, error) {
	return control.ObservabilityReport{}, nil
}

// eventReplicas are API replicas on one database: any number of stores with
// the analytics store, or without it as a replica started without a
// ClickHouse connection. The database's clock is the one clock they share.
type eventReplicas struct {
	plain     *Store
	dsn       string
	analytics *captureAnalytics
	adminID   string
	fixture   eventFixture
}

func openEventReplicas(t *testing.T) *eventReplicas {
	t.Helper()
	db, dsn := openScratchSchema(t, true)
	plain, adminID := seedIsolatedStore(t, db, time.Now)
	return &eventReplicas{plain: plain, dsn: dsn, analytics: &captureAnalytics{}, adminID: adminID, fixture: newEventFixture(t, plain, adminID)}
}

// withAnalytics opens another replica that has the analytics connection.
func (r *eventReplicas) withAnalytics() *Store {
	return NewStore(r.plain.db, time.Now).WithEventAnalytics(r.analytics)
}

// named opens a replica on a connection pool of its own whose backends carry
// name as their application_name, so a test can tell which of its operations
// waits for which lock.
func (r *eventReplicas) named(t *testing.T, name string, analytics bool) *Store {
	t.Helper()
	db, err := sql.Open("pgx", r.dsn+"&application_name="+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := NewStore(db, time.Now)
	if analytics {
		store = store.WithEventAnalytics(r.analytics)
	}
	return store
}

// recycled ingests events no replica has delivered, and moves them to the
// recycle bin.
func (r *eventReplicas) recycled(t *testing.T, count int) []string {
	t.Helper()
	ids := make([]string, count)
	for i := range ids {
		ids[i] = r.fixture.ingest(t, r.plain, "event")
	}
	if changed, err := r.plain.DeleteEvents(t.Context(), r.adminID, ids); err != nil || len(changed) != count {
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
// locks other statements can be observed waiting for.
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

func (h *eventLockHolder) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := h.tx.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (h *eventLockHolder) commit(t *testing.T) {
	t.Helper()
	if err := h.tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// waitingBehindSQL counts the backends of application $1 that wait for a lock
// held by backend $2, directly or queued behind another backend that does.
const waitingBehindSQL = `
	WITH RECURSIVE behind(pid) AS (
		SELECT pid FROM pg_stat_activity WHERE $2::int = ANY(pg_blocking_pids(pid))
		UNION
		SELECT a.pid FROM pg_stat_activity a JOIN behind b ON b.pid = ANY(pg_blocking_pids(a.pid))
	)
	SELECT count(*) FROM pg_stat_activity a JOIN behind b ON b.pid = a.pid WHERE a.application_name = $1`

// awaitWaiting returns once every named replica has a backend waiting behind
// a lock the holder's backend holds, so a test releases the lock only after
// the operations under test have reached it. It fails if an operation returns
// first: it never waited.
func awaitWaiting(t *testing.T, db *sql.DB, holderPID int, names []string, operations ...eventAsync) {
	t.Helper()
	awaitCondition(t, db, operations, func() (bool, string) {
		for _, name := range names {
			var waiting int
			if err := db.QueryRowContext(t.Context(), waitingBehindSQL, name, holderPID).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting == 0 {
				return false, name + " is not waiting behind backend " + strconv.Itoa(holderPID)
			}
		}
		return true, ""
	})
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

var errAnalyticsDown = errors.New("analytics unavailable")
