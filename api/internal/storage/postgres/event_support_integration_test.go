package postgres

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// analyticsStore stands in for ClickHouse with state: it keeps the rows it
// is given, removes the ones it is told to delete, and lets a test hold an
// insert or a deletion in flight. A late insert brings a deleted event back,
// as it would in the real thing.
type analyticsStore struct {
	mu           sync.Mutex
	rows         map[string]control.SecurityEvent
	inserts      int
	deletions    [][]string
	timeLeft     []time.Duration
	deleteErr    error
	beforeInsert func(context.Context)
	afterInsert  func()
	beforeDelete func()
}

func newAnalyticsStore() *analyticsStore {
	return &analyticsStore{rows: map[string]control.SecurityEvent{}}
}

func (a *analyticsStore) IngestEvent(ctx context.Context, event control.SecurityEvent) error {
	return a.IngestEvents(ctx, []control.SecurityEvent{event})
}

func (a *analyticsStore) IngestEvents(ctx context.Context, events []control.SecurityEvent) error {
	a.mu.Lock()
	before, after := a.beforeInsert, a.afterInsert
	left := time.Duration(-1)
	if deadline, ok := ctx.Deadline(); ok {
		left = time.Until(deadline)
	}
	a.timeLeft = append(a.timeLeft, left)
	a.mu.Unlock()
	if before != nil {
		before(ctx)
	}
	a.mu.Lock()
	a.inserts++
	for _, event := range events {
		a.rows[event.ID] = event
	}
	a.mu.Unlock()
	if after != nil {
		after()
	}
	return nil
}

func (a *analyticsStore) DeleteEvents(_ context.Context, ids []string) error {
	a.mu.Lock()
	before := a.beforeDelete
	a.mu.Unlock()
	if before != nil {
		before()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleteErr != nil {
		return a.deleteErr
	}
	a.deletions = append(a.deletions, slices.Clone(ids))
	for _, id := range ids {
		delete(a.rows, id)
	}
	return nil
}

func (a *analyticsStore) IngestDependency(context.Context, control.Dependency, string) error {
	return nil
}

func (a *analyticsStore) EventOverview(context.Context) (control.EventOverview, error) {
	return control.EventOverview{}, nil
}

func (a *analyticsStore) Observability(context.Context, control.ObservabilityQuery) (control.ObservabilityReport, error) {
	return control.ObservabilityReport{}, nil
}

func (a *analyticsStore) has(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.rows[id]
	return ok
}

func (a *analyticsStore) insertCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inserts
}

func (a *analyticsStore) deletionCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.deletions)
}

func (a *analyticsStore) failDeletions(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deleteErr = err
}

func (a *analyticsStore) holdInserts(hook func(context.Context)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.beforeInsert = hook
}

func (a *analyticsStore) holdDeletions(hook func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.beforeDelete = hook
}

// eventReplicas are API replicas on one database: any number of stores with
// the analytics store, or without it as a replica started without a
// ClickHouse connection. The database's clock is the one clock they share.
type eventReplicas struct {
	plain     *Store
	analytics *analyticsStore
	adminID   string
	fixture   eventFixture
}

func openEventReplicas(t *testing.T) *eventReplicas {
	t.Helper()
	plain, adminID := openIsolatedStore(t, time.Now)
	return &eventReplicas{plain: plain, analytics: newAnalyticsStore(), adminID: adminID, fixture: newEventFixture(t, plain, adminID)}
}

// withAnalytics opens another replica that has the analytics connection.
func (r *eventReplicas) withAnalytics() *Store {
	return NewStore(r.plain.db, time.Now).WithEventAnalytics(r.analytics)
}

// withoutAnalytics opens another replica that has none.
func (r *eventReplicas) withoutAnalytics() *Store {
	return NewStore(r.plain.db, time.Now)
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

// deliveredRecycled ingests events through a replica with analytics, which
// delivers them at once, and moves them to the recycle bin: events whose purge
// owes analytics a deletion.
func (r *eventReplicas) deliveredRecycled(t *testing.T, count int) []string {
	t.Helper()
	ids := make([]string, count)
	for i := range ids {
		ids[i] = r.fixture.ingest(t, r.withAnalytics(), "delivered")
		if !r.analytics.has(ids[i]) {
			t.Fatalf("expected %s to be delivered", ids[i])
		}
	}
	if changed, err := r.plain.DeleteEvents(t.Context(), r.adminID, ids); err != nil || len(changed) != count {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	return ids
}

// advance moves every lease and due time the stores keep d into the past,
// which is d passing on the database's clock.
func (r *eventReplicas) advance(t *testing.T, d time.Duration) {
	t.Helper()
	for _, statement := range []string{
		`UPDATE event_ingest_outbox SET lease_until = lease_until - make_interval(secs => $1::float8) WHERE lease_until IS NOT NULL`,
		`UPDATE event_purges SET due_at = due_at - make_interval(secs => $1::float8), final_at = final_at - make_interval(secs => $1::float8),
			lease_until = lease_until - make_interval(secs => $1::float8)`,
	} {
		if _, err := r.plain.db.ExecContext(t.Context(), statement, d.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *eventReplicas) databaseNow(t *testing.T) time.Time {
	t.Helper()
	var now time.Time
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now.UTC()
}

// finishPurges lets every lease and delay run out and runs the jobs that are
// then due, as a replica with analytics does, until none is left.
func (r *eventReplicas) finishPurges(t *testing.T) {
	t.Helper()
	r.advance(t, time.Hour)
	for range 3 {
		if len(r.jobs(t)) == 0 {
			return
		}
		if _, err := r.withAnalytics().ProcessEventPurges(t.Context(), "finisher", 10, time.Minute); err != nil {
			t.Fatalf("finish purges: %v", err)
		}
	}
	t.Fatalf("expected every purge job to end, left %+v", r.jobs(t))
}

type purgeJob struct {
	id        string
	eventIDs  string
	dueAt     time.Time
	finalAt   time.Time
	attempts  int
	claimedBy sql.NullString
}

func (r *eventReplicas) jobs(t *testing.T) []purgeJob {
	t.Helper()
	rows, err := r.plain.db.QueryContext(t.Context(), `
		SELECT id, array_to_string(event_ids, ','), due_at, final_at, attempts, claimed_by FROM event_purges ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var jobs []purgeJob
	for rows.Next() {
		var job purgeJob
		if err := rows.Scan(&job.id, &job.eventIDs, &job.dueAt, &job.finalAt, &job.attempts, &job.claimedBy); err != nil {
			t.Fatal(err)
		}
		job.dueAt, job.finalAt = job.dueAt.UTC(), job.finalAt.UTC()
		jobs = append(jobs, job)
	}
	return jobs
}

func (r *eventReplicas) eventRow(t *testing.T, id string) (message string, purged bool) {
	t.Helper()
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT message, purged_at IS NOT NULL FROM event_ingest_outbox WHERE id = $1`, id).Scan(&message, &purged); err != nil {
		t.Fatalf("event %s: %v", id, err)
	}
	return message, purged
}

func assertTombstones(t *testing.T, db *sql.DB, ids []string) {
	t.Helper()
	var count int
	if err := db.QueryRowContext(t.Context(), `
		SELECT count(*) FROM event_ingest_outbox
		WHERE id = ANY($1::text[]) AND purged_at IS NOT NULL AND message = '' AND attributes = '{}'::jsonb AND hook = '' AND severity = '' AND policy_id IS NULL
	`, ids).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != len(ids) {
		t.Fatalf("expected %d payload-free tombstones, got %d", len(ids), count)
	}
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

// awaitBlocked returns once PostgreSQL reports count backends waiting for a
// lock, directly or queued behind another waiter, on what the holder's backend
// holds (the holder is the only backend that never waits), so a test releases the lock only after the
// operations under test have reached it. It fails if one of them returns
// first: it never waited.
func awaitBlocked(t *testing.T, db *sql.DB, holder *eventLockHolder, count int, operations ...eventAsync) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		for _, operation := range operations {
			if err, done := operation.finished(); done {
				t.Fatalf("an operation returned (%v) without waiting for the lock held by backend %d", err, holder.pid)
			}
		}
		var waiting int
		if err := db.QueryRowContext(t.Context(), `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> $1 AND cardinality(pg_blocking_pids(pid)) > 0
		`, holder.pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= count {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d backends to wait behind the lock held by backend %d, saw %d", count, holder.pid, waiting)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// awaitStatementBlocked returns once a backend running a statement that
// starts with prefix waits for a lock. It fails if the operation returns first.
func awaitStatementBlocked(t *testing.T, db *sql.DB, prefix string, operation eventAsync) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if err, done := operation.finished(); done {
			t.Fatalf("%s returned (%v) without waiting for a lock", prefix, err)
		}
		var waiting int
		if err := db.QueryRowContext(t.Context(), `
			SELECT count(*) FROM pg_stat_activity WHERE query LIKE $1 || '%' AND cardinality(pg_blocking_pids(pid)) > 0
		`, prefix).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no backend running %q waited for a lock", prefix)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

var errAnalyticsDown = errors.New("analytics unavailable")
