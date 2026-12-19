package postgres

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// analyticsRow is one physical row of an analytics event table.
type analyticsRow struct {
	generation int64
	id         string
	version    int
	deleted    bool
	message    string
}

// analyticsStore stands in for the ClickHouse event tables. It keeps every
// physical row it is given, so a duplicate delivery shows as two rows, and
// reads them the way FINAL does: per generation the row with the highest
// version (the later of equals), left out when it is a tombstone. A
// retraction writes tombstones and then deletes the data rows they mask, as
// RetractEvents does. A test can hold or fail either write, or let a
// projection store its rows and then lose the acknowledgement.
type analyticsStore struct {
	mu                  sync.Mutex
	rows                []analyticsRow
	projections         int
	retractionCalls     int
	projectErr          error
	retractErr          error
	loseAcknowledgement bool
	beforeProject       func(context.Context)
	afterProject        func()
	beforeRetract       func()
}

var errAcknowledgementLost = errors.New("connection reset before the server answered")

func newAnalyticsStore() *analyticsStore {
	return &analyticsStore{}
}

func (a *analyticsStore) ProjectEvents(ctx context.Context, events []control.ProjectedEvent) error {
	a.mu.Lock()
	before, after := a.beforeProject, a.afterProject
	a.mu.Unlock()
	if before != nil {
		before(ctx)
	}
	a.mu.Lock()
	a.projections++
	if a.projectErr != nil {
		defer a.mu.Unlock()
		return a.projectErr
	}
	for _, event := range events {
		a.rows = append(a.rows, analyticsRow{generation: event.Generation, id: event.ID, version: 1, message: event.Message})
	}
	lost := a.loseAcknowledgement
	a.mu.Unlock()
	if after != nil {
		after()
	}
	if lost {
		return errAcknowledgementLost
	}
	return nil
}

func (a *analyticsStore) RetractEvents(_ context.Context, retractions []control.EventRetraction) error {
	a.mu.Lock()
	before := a.beforeRetract
	a.mu.Unlock()
	if before != nil {
		before()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.retractionCalls++
	if a.retractErr != nil {
		return a.retractErr
	}
	retracted := map[int64]bool{}
	for _, r := range retractions {
		a.rows = append(a.rows, analyticsRow{generation: r.Generation, id: r.ID, version: 2, deleted: true})
		retracted[r.Generation] = true
	}
	a.rows = slices.DeleteFunc(a.rows, func(row analyticsRow) bool { return retracted[row.generation] && !row.deleted })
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

// visible is what a FINAL read returns.
func (a *analyticsStore) visible() []analyticsRow {
	a.mu.Lock()
	defer a.mu.Unlock()
	winners := map[int64]analyticsRow{}
	var order []int64
	for _, row := range a.rows {
		winner, seen := winners[row.generation]
		if !seen {
			order = append(order, row.generation)
		}
		if !seen || row.version >= winner.version {
			winners[row.generation] = row
		}
	}
	var live []analyticsRow
	for _, generation := range order {
		if winner := winners[generation]; !winner.deleted {
			live = append(live, winner)
		}
	}
	return live
}

// liveGenerations are the generations of id that reads see.
func (a *analyticsStore) liveGenerations(id string) []int64 {
	var generations []int64
	for _, row := range a.visible() {
		if row.id == id {
			generations = append(generations, row.generation)
		}
	}
	return generations
}

func (a *analyticsStore) has(id string) bool {
	return len(a.liveGenerations(id)) > 0
}

// dataRows counts the physical data rows of id, which reads collapse or hide.
func (a *analyticsStore) dataRows(id string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	count := 0
	for _, row := range a.rows {
		if row.id == id && !row.deleted {
			count++
		}
	}
	return count
}

func (a *analyticsStore) projectionCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.projections
}

func (a *analyticsStore) retractionCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.retractionCalls
}

func (a *analyticsStore) set(change func(*analyticsStore)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

// holdNextRetraction makes the next retraction wait for release, once it has
// signalled reached; later retractions run at once.
func (a *analyticsStore) holdNextRetraction() (reached chan struct{}, release chan struct{}) {
	reached, release = make(chan struct{}), make(chan struct{})
	a.set(func(a *analyticsStore) {
		a.beforeRetract = func() {
			a.set(func(a *analyticsStore) { a.beforeRetract = nil })
			close(reached)
			<-release
		}
	})
	return reached, release
}

// eventReplicas are API replicas on one database: any number of stores with
// the analytics store, or without it as a replica started without a
// ClickHouse connection. The database's clock is the one clock they share.
type eventReplicas struct {
	plain     *Store
	dsn       string
	analytics *analyticsStore
	adminID   string
	fixture   eventFixture
}

func openEventReplicas(t *testing.T) *eventReplicas {
	t.Helper()
	db, dsn := openScratchSchema(t, true)
	plain, adminID := seedIsolatedStore(t, db, time.Now)
	return &eventReplicas{plain: plain, dsn: dsn, analytics: newAnalyticsStore(), adminID: adminID, fixture: newEventFixture(t, plain, adminID)}
}

// withAnalytics opens another replica that has the analytics connection.
func (r *eventReplicas) withAnalytics() *Store {
	return NewStore(r.plain.db, time.Now).WithEventAnalytics(r.analytics)
}

// withoutAnalytics opens another replica that has none.
func (r *eventReplicas) withoutAnalytics() *Store {
	return NewStore(r.plain.db, time.Now)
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

// deliveredRecycled ingests events through a replica with analytics, which
// delivers them at once, and moves them to the recycle bin.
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

// purge purges events as a replica with analytics.
func (r *eventReplicas) purge(t *testing.T, ids ...string) {
	t.Helper()
	if changed, err := r.withAnalytics().PurgeEvents(t.Context(), r.adminID, ids); err != nil || !slices.Equal(changed, ids) {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
}

// advance moves every lease and due time the stores keep d into the past,
// which is d passing on the database's clock.
func (r *eventReplicas) advance(t *testing.T, d time.Duration) {
	t.Helper()
	for _, statement := range []string{
		`UPDATE event_ingest_outbox SET lease_until = lease_until - make_interval(secs => $1::float8) WHERE lease_until IS NOT NULL`,
		`UPDATE event_retractions SET due_at = due_at - make_interval(secs => $1::float8), lease_until = lease_until - make_interval(secs => $1::float8)`,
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

// finishRetractions lets every lease and delay run out and runs the
// retractions that are then due, as a replica with analytics does, until none
// is left.
func (r *eventReplicas) finishRetractions(t *testing.T) {
	t.Helper()
	r.advance(t, time.Hour)
	for range 3 {
		if len(r.retractions(t)) == 0 {
			return
		}
		if _, err := r.withAnalytics().ProcessEventRetractions(t.Context(), "finisher", 100, time.Minute); err != nil {
			t.Fatalf("finish retractions: %v", err)
		}
	}
	t.Fatalf("expected every retraction to end, left %+v", r.retractions(t))
}

type pendingRetraction struct {
	generation int64
	eventID    string
	dueAt      time.Time
	attempts   int
	claimedBy  sql.NullString
}

func (r *eventReplicas) retractions(t *testing.T) []pendingRetraction {
	t.Helper()
	rows, err := r.plain.db.QueryContext(t.Context(), `SELECT generation, event_id, due_at, attempts, claimed_by FROM event_retractions ORDER BY generation`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var pending []pendingRetraction
	for rows.Next() {
		var p pendingRetraction
		if err := rows.Scan(&p.generation, &p.eventID, &p.dueAt, &p.attempts, &p.claimedBy); err != nil {
			t.Fatal(err)
		}
		p.dueAt = p.dueAt.UTC()
		pending = append(pending, p)
	}
	return pending
}

func (r *eventReplicas) generation(t *testing.T, id string) int64 {
	t.Helper()
	var generation int64
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT generation FROM event_ingest_outbox WHERE id = $1`, id).Scan(&generation); err != nil {
		t.Fatalf("generation of %s: %v", id, err)
	}
	return generation
}

func (r *eventReplicas) eventRow(t *testing.T, id string) (message string, purged bool) {
	t.Helper()
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT message, purged_at IS NOT NULL FROM event_ingest_outbox WHERE id = $1`, id).Scan(&message, &purged); err != nil {
		t.Fatalf("event %s: %v", id, err)
	}
	return message, purged
}

func (r *eventReplicas) eventExists(t *testing.T, id string) bool {
	t.Helper()
	var count int
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT count(*) FROM event_ingest_outbox WHERE id = $1`, id).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count == 1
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
