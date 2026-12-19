package postgres

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type eventFixture struct {
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newEventFixture(t *testing.T, store *Store, actorID string) eventFixture {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Events " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "events-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	return eventFixture{app: app, env: env, agent: agent}
}

// event is a hook event: attack alert rules other tests leave in the shared
// database would queue a delivery for every attack.
func (f eventFixture) event(message string) control.SecurityEvent {
	return control.SecurityEvent{
		Type: "hook", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID,
		Hook: "sql", Severity: "low", Message: message, Attributes: map[string]any{"request.uri": "/search?q=1"},
	}
}

func (f eventFixture) ingest(t *testing.T, store *Store, message string) string {
	t.Helper()
	event, err := store.IngestEvent(t.Context(), f.event(message))
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	return event.ID
}

func explain(t *testing.T, db *sql.DB, query string, args []any) string {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	// The test tables are small enough that a sequential scan would win on
	// cost; turning scans off asks whether an index can serve the order.
	if _, err := tx.ExecContext(t.Context(), `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(t.Context(), "EXPLAIN "+query, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	return strings.Join(plan, "\n")
}

// The live list and the recycle bin each read a partial index in the list's
// order, comparing ids bytewise, so a page is cut from the index without
// sorting the application's events.
func TestPostgresEventBrowseIndexesServeTheListOrder(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	fixture := newEventFixture(t, store, adminID)
	fixture.ingest(t, store, "indexed")
	for name, want := range map[string]string{
		"idx_event_ingest_outbox_browse":      `(application_id, occurred_at DESC, id COLLATE "C" DESC) WHERE (deleted_at IS NULL)`,
		"idx_event_ingest_outbox_recycle_bin": `(application_id, occurred_at DESC, id COLLATE "C" DESC) WHERE ((deleted_at IS NOT NULL) AND (purged_at IS NULL))`,
	} {
		var definition string
		if err := store.db.QueryRowContext(t.Context(), `SELECT indexdef FROM pg_indexes WHERE indexname = $1`, name).Scan(&definition); err != nil {
			t.Fatalf("index %s: %v", name, err)
		}
		if !strings.HasSuffix(definition, want) {
			t.Fatalf("expected %s to end with %s, got %s", name, want, definition)
		}
	}
	cursor := &control.EventCursor{OccurredAt: time.Now().UTC(), ID: "evt_cursor"}
	for index, filter := range map[string]control.EventFilter{
		"idx_event_ingest_outbox_browse":      {ApplicationID: fixture.app.ID},
		"idx_event_ingest_outbox_recycle_bin": {ApplicationID: fixture.app.ID, Deleted: true},
	} {
		query, args := eventListSQL(nil, filter, cursor, control.DefaultEventPageSize+1)
		plan := explain(t, store.db, query, args)
		if !regexp.MustCompile(`Limit .*\n\s*->  Index Scan using ` + index + ` on event_ingest_outbox`).MatchString(plan) {
			t.Fatalf("expected the page cut from %s in order, before any sort or join, got:\n%s", index, plan)
		}
	}
}

// Events of one microsecond are ordered by their ids' bytes, the order Go
// compares them in, whatever the database's collation.
func TestPostgresEventTiesCompareIdsBytewise(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	fixture := newEventFixture(t, store, adminID)
	at := time.Date(2026, 6, 1, 12, 0, 0, 123_456_000, time.UTC)
	suffix := strings.TrimPrefix(fixture.app.ID, "app_")
	upper, lower := "evt_tie_"+suffix+"_B", "evt_tie_"+suffix+"_a"
	for _, id := range []string{upper, lower} {
		if _, err := store.db.ExecContext(t.Context(), `
			INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, policy_version, hook, algorithm, severity, message, attributes, occurred_at, ingested_at)
			VALUES ($1, 'attack', $2, $3, $4, 0, 'sql', '', 'high', 'tie', '{}'::jsonb, $5, $5)
		`, id, fixture.app.ID, fixture.env.ID, fixture.agent.ID, at); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	filter := control.EventFilter{ApplicationID: fixture.app.ID}
	first, err := store.ListEvents(t.Context(), filter, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || first.Items[0].ID != lower || first.Next == nil {
		t.Fatalf("expected %s first (a sorts after B bytewise), got %#v", lower, first)
	}
	second, err := store.ListEvents(t.Context(), filter, first.Next, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 1 || second.Items[0].ID != upper || !second.Items[0].OccurredAt.Equal(at) {
		t.Fatalf("expected %s at %s on the second page, got %#v", upper, at.Format(time.RFC3339Nano), second.Items)
	}
}

type testClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// purgeAnalytics records deliveries and deletions.
type purgeAnalytics struct {
	captureAnalytics
	mu        sync.Mutex
	deletions [][]string
	deleteErr error
}

func (p *purgeAnalytics) DeleteEvents(_ context.Context, ids []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.deleteErr != nil {
		return p.deleteErr
	}
	p.deletions = append(p.deletions, slices.Clone(ids))
	return nil
}

func (p *purgeAnalytics) deletionCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.deletions)
}

type purgeJob struct {
	eventIDs string
	purgedAt time.Time
	dueAt    time.Time
	attempts int
	claimed  bool
}

func purgeJobs(t *testing.T, db *sql.DB) []purgeJob {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT array_to_string(event_ids, ','), purged_at, due_at, attempts, claimed_by IS NOT NULL FROM event_purges ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var jobs []purgeJob
	for rows.Next() {
		var job purgeJob
		if err := rows.Scan(&job.eventIDs, &job.purgedAt, &job.dueAt, &job.attempts, &job.claimed); err != nil {
			t.Fatal(err)
		}
		job.purgedAt, job.dueAt = job.purgedAt.UTC(), job.dueAt.UTC()
		jobs = append(jobs, job)
	}
	return jobs
}

// openIsolatedStore seeds a fresh schema that is dropped when the test ends.
// Event tests write many rows; in the shared database they would crowd out
// the rows that tests on a fixed clock look for among the newest.
func openIsolatedStore(t *testing.T, now func() time.Time) (*Store, string) {
	t.Helper()
	store := NewStore(openScratchDB(t), now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	session, _, err := store.Login(t.Context(), "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return store, session.UserID
}

// openPurgeStores opens two stores on a fresh schema with one clock: one
// delivers to analytics, the other has none, so its events stay undelivered.
func openPurgeStores(t *testing.T) (*Store, *Store, *purgeAnalytics, *testClock, string) {
	t.Helper()
	clock := &testClock{at: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	plain, adminID := openIsolatedStore(t, clock.now)
	analytics := &purgeAnalytics{}
	return NewStore(plain.db, clock.now).WithEventAnalytics(analytics), plain, analytics, clock, adminID
}

// A purge marks its events and queues a job in one transaction; analytics
// deletes them at once and again after the delivery horizon; marked events
// are never delivered; then the payload is cleared and the row stays as a
// tombstone that deduplicates a replayed batch. Moving an event to the
// recycle bin leaves analytics alone.
func TestPostgresPurgeDeletesFromAnalyticsTwiceThenLeavesATombstone(t *testing.T) {
	store, plain, analytics, clock, adminID := openPurgeStores(t)
	ctx := t.Context()
	fixture := newEventFixture(t, store, adminID)
	batch := []control.SecurityEvent{fixture.event("delivered")}
	batch[0].ID = "client-1"
	if result, err := store.IngestEventsBatch(ctx, batch); err != nil || result.Accepted != 1 {
		t.Fatalf("ingest batch: %+v %v", result, err)
	}
	delivered := control.ScopedBatchEventID(fixture.app.ID, fixture.env.ID, fixture.agent.ID, "client-1")
	undelivered := fixture.ingest(t, plain, "undelivered")
	if len(analytics.events) != 1 {
		t.Fatalf("expected one inline delivery, got %d", len(analytics.events))
	}
	if count, err := store.UndeliveredEventOutboxCount(ctx); err != nil || count != 1 {
		t.Fatalf("expected one undelivered event, got %d (%v)", count, err)
	}

	ids := []string{delivered, undelivered}
	if changed, err := store.DeleteEvents(ctx, adminID, ids); err != nil || len(changed) != 2 {
		t.Fatalf("delete: %v %v", changed, err)
	}
	if analytics.deletionCount() != 0 {
		t.Fatal("expected the recycle bin to keep events in analytics")
	}
	if count, err := store.UndeliveredEventOutboxCount(ctx); err != nil || count != 1 {
		t.Fatalf("expected a deleted event to stay due for analytics, got %d (%v)", count, err)
	}

	purgedAt := clock.now()
	if changed, err := store.PurgeEvents(ctx, adminID, ids); err != nil || !slices.Equal(changed, ids) {
		t.Fatalf("purge: %v %v", changed, err)
	}
	if analytics.deletionCount() != 1 || !slices.Equal(analytics.deletions[0], ids) {
		t.Fatalf("expected one immediate analytics deletion of %v, got %v", ids, analytics.deletions)
	}
	jobs := purgeJobs(t, store.db)
	if len(jobs) != 1 || jobs[0].eventIDs != delivered+","+undelivered || !jobs[0].purgedAt.Equal(purgedAt) ||
		!jobs[0].dueAt.Equal(purgedAt.Add(eventPurgeHorizon)) || jobs[0].attempts != 0 || jobs[0].claimed {
		t.Fatalf("expected one released job due at the horizon, got %+v", jobs)
	}
	var message string
	if err := store.db.QueryRowContext(ctx, `SELECT message FROM event_ingest_outbox WHERE id = $1`, delivered).Scan(&message); err != nil || message != "delivered" {
		t.Fatalf("expected the payload kept until the horizon, got %q (%v)", message, err)
	}
	if count, err := store.UndeliveredEventOutboxCount(ctx); err != nil || count != 0 {
		t.Fatalf("expected a purged event to leave the delivery backlog, got %d (%v)", count, err)
	}
	if drained, err := store.DrainEventOutbox(ctx, 10); err != nil || drained != 0 || len(analytics.events) != 1 {
		t.Fatalf("expected no delivery of a purged event, drained %d, delivered %d (%v)", drained, len(analytics.events), err)
	}

	clock.advance(eventPurgeHorizon - time.Second)
	if finished, err := store.ProcessEventPurges(ctx, "worker-1", 10, 30*time.Second); err != nil || finished != 0 || analytics.deletionCount() != 1 {
		t.Fatalf("expected the job to wait for the horizon, finished %d, deletions %d (%v)", finished, analytics.deletionCount(), err)
	}
	clock.advance(time.Second)
	if finished, err := store.ProcessEventPurges(ctx, "worker-1", 10, 30*time.Second); err != nil || finished != 1 {
		t.Fatalf("expected the job to finish at the horizon, finished %d (%v)", finished, err)
	}
	if analytics.deletionCount() != 2 || !slices.Equal(analytics.deletions[1], ids) {
		t.Fatalf("expected a second analytics deletion, got %v", analytics.deletions)
	}
	if jobs := purgeJobs(t, store.db); len(jobs) != 0 {
		t.Fatalf("expected the job to end, got %+v", jobs)
	}
	assertTombstones(t, store.db, ids)

	result, err := store.IngestEventsBatch(ctx, batch)
	if err != nil || result.Accepted != 0 || result.Deduplicated != 1 {
		t.Fatalf("expected the replayed batch to be deduplicated, got %+v (%v)", result, err)
	}
	if len(analytics.events) != 1 {
		t.Fatalf("expected the replay to deliver nothing, got %d deliveries", len(analytics.events))
	}
	assertTombstones(t, store.db, ids)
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

// A failed analytics deletion is retried with backoff; a retry before the
// horizon still waits for the horizon before the job ends.
func TestPostgresPurgeRetriesAFailedAnalyticsDeletion(t *testing.T) {
	store, _, analytics, clock, adminID := openPurgeStores(t)
	ctx := t.Context()
	fixture := newEventFixture(t, store, adminID)
	id := fixture.ingest(t, store, "retried")
	if _, err := store.DeleteEvents(ctx, adminID, []string{id}); err != nil {
		t.Fatal(err)
	}
	analytics.deleteErr = errors.New("clickhouse unavailable")
	purgedAt := clock.now()
	if changed, err := store.PurgeEvents(ctx, adminID, []string{id}); err != nil || len(changed) != 1 {
		t.Fatalf("expected the purge to commit while analytics is down, got %v (%v)", changed, err)
	}
	if jobs := purgeJobs(t, store.db); len(jobs) != 1 || jobs[0].attempts != 1 || !jobs[0].dueAt.Equal(purgedAt.Add(eventPurgeRetryStep)) {
		t.Fatalf("expected a retry after one step, got %+v", jobs)
	}
	clock.advance(eventPurgeRetryStep)
	if finished, err := store.ProcessEventPurges(ctx, "worker-1", 10, 30*time.Second); err == nil || finished != 0 {
		t.Fatalf("expected the second attempt to fail, finished %d (%v)", finished, err)
	}
	if jobs := purgeJobs(t, store.db); len(jobs) != 1 || jobs[0].attempts != 2 || !jobs[0].dueAt.Equal(clock.now().Add(2*eventPurgeRetryStep)) {
		t.Fatalf("expected the backoff to grow, got %+v", jobs)
	}
	analytics.deleteErr = nil
	clock.advance(2 * eventPurgeRetryStep)
	if finished, err := store.ProcessEventPurges(ctx, "worker-1", 10, 30*time.Second); err != nil || finished != 1 {
		t.Fatalf("expected a deletion after the horizon to end the job, finished %d (%v)", finished, err)
	}
	assertTombstones(t, store.db, []string{id})
}

// Restore and purge of the same events race; each event ends restored or
// purged, never both, and neither batch fails.
func TestPostgresRestoreAndPurgeExcludeEachOther(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	ctx := t.Context()
	fixture := newEventFixture(t, store, adminID)
	for round := range 10 {
		ids := make([]string, 6)
		for i := range ids {
			ids[i] = fixture.ingest(t, store, "raced")
		}
		if _, err := store.DeleteEvents(ctx, adminID, ids); err != nil {
			t.Fatal(err)
		}
		reversed := slices.Clone(ids)
		slices.Reverse(reversed)
		var restored, purged []string
		var restoreErr, purgeErr error
		var wg sync.WaitGroup
		wg.Go(func() { restored, restoreErr = store.RestoreEvents(ctx, adminID, ids) })
		wg.Go(func() { purged, purgeErr = store.PurgeEvents(ctx, adminID, reversed) })
		wg.Wait()
		if restoreErr != nil || purgeErr != nil {
			t.Fatalf("round %d: restore %v, purge %v", round, restoreErr, purgeErr)
		}
		all := append(slices.Clone(restored), purged...)
		slices.Sort(all)
		want := slices.Sorted(slices.Values(ids))
		if !slices.Equal(all, want) {
			t.Fatalf("round %d: expected each event changed once, restored %v purged %v", round, restored, purged)
		}
		for _, id := range restored {
			if event, err := store.GetEvent(ctx, id); err != nil || event.DeletedAt != nil {
				t.Fatalf("round %d: expected %s live, got %#v (%v)", round, id, event, err)
			}
		}
		for _, id := range purged {
			if _, err := store.GetEvent(ctx, id); !errors.Is(err, control.ErrNotFound) {
				t.Fatalf("round %d: expected %s purged, got %v", round, id, err)
			}
		}
	}
}
