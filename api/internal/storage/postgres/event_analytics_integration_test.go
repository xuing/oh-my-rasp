package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	chstore "github.com/ohmyrasp/control-plane/internal/storage/clickhouse"
)

// These tests run the Postgres store against a real ClickHouse database of
// their own (openRebuildEnv).

func cleanupBefore(at time.Time) control.MaintenanceCleanupRequest {
	return control.MaintenanceCleanupRequest{Before: at, IncludeEvents: true, Confirmation: "CLEAR_OPERATIONAL_DATA"}
}

// awaitMutations waits for the ALTER TABLE ... DELETE statements the test's
// database still runs, which cleanup leaves to ClickHouse.
func (e *rebuildEnv) awaitMutations(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var running uint64
		if err := e.ch.QueryRowContext(t.Context(), `SELECT count() FROM system.mutations WHERE database = currentDatabase() AND NOT is_done`).Scan(&running); err != nil {
			t.Fatal(err)
		}
		if running == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d mutations still running", running)
		}
	}
}

func (e *rebuildEnv) rowsOfGeneration(t *testing.T, table string, generation int64) uint64 {
	t.Helper()
	var count uint64
	if err := e.ch.QueryRowContext(t.Context(), `SELECT count() FROM `+table+` WHERE generation = ?`, generation).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (e *rebuildEnv) generationOf(t *testing.T, id string) int64 {
	t.Helper()
	var generation int64
	if err := e.plain.db.QueryRowContext(t.Context(), `SELECT generation FROM event_ingest_outbox WHERE id = $1`, id).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	return generation
}

func (e *rebuildEnv) recycleAndPurge(t *testing.T, store *Store, ids ...string) {
	t.Helper()
	if changed, err := store.DeleteEvents(e.admin.In(t.Context()), ids); err != nil || len(changed) != len(ids) {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	if changed, err := store.PurgeEvents(e.admin.In(t.Context()), ids); err != nil || len(changed) != len(ids) {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
}

// H1: maintenance runs after a purge's retraction succeeded and before a
// delivery of the same event that was already on its way lands. Cleanup
// removes the purged row from Postgres, which owes nothing any more, but
// leaves the tombstone, which keeps hiding the late delivery.
func TestPostgresCleanupBetweenARetractionAndALateDeliveryKeepsItHidden(t *testing.T) {
	ctx := t.Context()
	e := openRebuildEnv(t)
	id := e.fixture.ingest(t, e.plain, "on its way when purged")
	late, err := e.store.claimEventOutbox(ctx, "slow-replica:claim", 10, time.Minute)
	if err != nil || len(late) != 1 {
		t.Fatalf("claim: %v (%v)", late, err)
	}
	e.recycleAndPurge(t, e.store, id)
	if owed := e.retractions(t); len(owed) != 0 {
		t.Fatalf("expected the purge to have retracted the event, owed %+v", owed)
	}
	if _, err := e.store.MaintenanceCleanup(e.admin.In(ctx), cleanupBefore(time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	e.awaitMutations(t)
	if e.eventExists(t, id) {
		t.Fatal("expected cleanup to remove the purged event, which owes nothing")
	}
	if _, err := e.store.deliverClaimed(ctx, "slow-replica:claim", late); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("expected the late delivery to land and find its event gone, got %v", err)
	}
	for _, table := range []string{"security_events", "hook_events"} {
		if generation, visible := e.live(t, table)[id]; visible {
			t.Fatalf("expected the purged event hidden in %s, generation %d is visible", table, generation)
		}
	}
}

// sweepingFirst lets a test act between a cleanup's Postgres commit and its
// analytics cleanup.
type sweepingFirst struct {
	*chstore.Analytics
	between func()
}

func (a sweepingFirst) CleanupOperationalData(ctx context.Context, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupReport, error) {
	a.between()
	return a.Analytics.CleanupOperationalData(ctx, request)
}

// M1: cleanup removes a purged event from Postgres, the agent replays it
// before the cleanup reaches analytics, and the replay is stored and
// projected under a new generation. The analytics cleanup sweeps the old
// generation, whose tombstone is past the horizon, and keeps the new one.
func TestPostgresReplayBetweenACleanupsTwoStoresSurvivesIt(t *testing.T) {
	ctx := t.Context()
	e := openRebuildEnv(t)
	event := e.fixture.event("replayed during cleanup")
	event.ID = "client-replayed"
	event.OccurredAt = time.Now().UTC().AddDate(0, -2, 0)
	batch := []control.SecurityEvent{event}
	if result, err := e.store.IngestEventsBatch(e.fixture.asAgent(t, e.store), batch); err != nil || result.Accepted != 1 {
		t.Fatalf("ingest: %+v (%v)", result, err)
	}
	id := control.ScopedBatchEventID(event.ApplicationID, event.EnvironmentID, event.AgentID, event.ID)
	first := e.generationOf(t, id)
	e.recycleAndPurge(t, e.store, id)
	for _, table := range eventProjectionTables {
		if _, err := e.ch.ExecContext(ctx, `ALTER TABLE `+table+` UPDATE ingested_at = ingested_at - toIntervalSecond(?) WHERE generation = ? SETTINGS mutations_sync = 2`,
			int64(chstore.EventTombstoneRetention/time.Second)+60, first); err != nil {
			t.Fatal(err)
		}
	}
	replayed := false
	cleaner := NewStore(e.plain.db, time.Now).WithEventAnalytics(sweepingFirst{Analytics: e.clickhouse, between: func() {
		result, err := e.store.IngestEventsBatch(e.fixture.asAgent(t, e.store), batch)
		replayed = err == nil && result.Accepted == 1
	}})
	if _, err := cleaner.MaintenanceCleanup(e.admin.In(ctx), cleanupBefore(time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	e.awaitMutations(t)
	if !replayed {
		t.Fatal("expected the replay accepted as a new event once cleanup removed the purged one")
	}
	second := e.generationOf(t, id)
	for _, table := range []string{"security_events", "hook_events"} {
		if generation := e.live(t, table)[id]; generation != second || second == first {
			t.Fatalf("expected %s to show the replay as generation %d (purged was %d), got %d", table, second, first, generation)
		}
		if rows := e.rowsOfGeneration(t, table, first); rows != 0 {
			t.Fatalf("expected the sweep to remove the purged generation from %s, %d rows left", table, rows)
		}
	}
}

// H2: ClickHouse refuses an insert spanning more than 100 month partitions.
// A delivery of 101 events, one a month, arrives whole.
func TestPostgresDeliversMoreMonthsThanAnInsertMaySpan(t *testing.T) {
	ctx := t.Context()
	e := openRebuildEnv(t)
	start := time.Date(2016, 1, 15, 12, 0, 0, 0, time.UTC)
	for i := range 101 {
		event := e.fixture.event("month")
		event.OccurredAt = start.AddDate(0, i, 0)
		if _, err := e.plain.IngestEvent(e.fixture.asAgent(t, e.plain), event); err != nil {
			t.Fatal(err)
		}
	}
	if sent, err := e.store.DrainEventOutbox(ctx, 200); err != nil || sent != 101 {
		t.Fatalf("expected one drain to deliver all 101 events, delivered %d (%v)", sent, err)
	}
	for _, table := range []string{"security_events", "hook_events"} {
		if live := e.live(t, table); len(live) != 101 {
			t.Fatalf("expected 101 events in %s, found %d", table, len(live))
		}
	}
}

// refusing is analytics that refuses every write holding one event.
type refusing struct {
	*chstore.Analytics
	id string
}

func (a refusing) ProjectEvents(ctx context.Context, events []control.ProjectedEvent) error {
	if slices.ContainsFunc(events, func(e control.ProjectedEvent) bool { return e.ID == a.id }) {
		return errors.New("refused")
	}
	return a.Analytics.ProjectEvents(ctx, events)
}

// A row analytics keeps refusing fails only its own writes: the rows it was
// claimed with arrive, it waits longer after each failure, and after five it
// is counted as quarantined until a write of it succeeds.
func TestPostgresIsolatesAnEventAnalyticsKeepsRefusing(t *testing.T) {
	ctx := t.Context()
	e := openRebuildEnv(t)
	healthy := []string{e.fixture.ingest(t, e.plain, "healthy 1"), e.fixture.ingest(t, e.plain, "healthy 2")}
	poison := e.fixture.ingest(t, e.plain, "refused")
	worker := NewStore(e.plain.db, time.Now).WithEventAnalytics(refusing{Analytics: e.clickhouse, id: poison})
	state := func() (attempts int, wait time.Duration) {
		t.Helper()
		var seconds float64
		if err := e.plain.db.QueryRowContext(ctx, `SELECT projection_attempts, EXTRACT(EPOCH FROM lease_until - clock_timestamp())::float8 FROM event_ingest_outbox WHERE id = $1`, poison).Scan(&attempts, &seconds); err != nil {
			t.Fatal(err)
		}
		return attempts, time.Duration(seconds * float64(time.Second))
	}
	for failure := 1; failure <= analyticsQuarantineAttempts; failure++ {
		if failure == 3 {
			healthy = append(healthy, e.fixture.ingest(t, e.plain, "healthy, claimed with a suspect"))
		}
		if _, err := worker.DrainEventOutbox(ctx, 100); err == nil {
			t.Fatalf("failure %d: expected the drain to report the refused write", failure)
		}
		attempts, wait := state()
		if want := max(analyticsRetryDelay(failure), time.Minute); attempts != failure || wait < want-5*time.Second || wait > want {
			t.Fatalf("failure %d: expected %d attempts and a wait of %s, got %d and %s", failure, failure, want, attempts, wait)
		}
		backlog, err := e.plain.EventAnalyticsBacklog(ctx)
		if err != nil || backlog.Unprojected != 1 || (backlog.QuarantinedProjections == 1) != (failure == analyticsQuarantineAttempts) {
			t.Fatalf("failure %d: expected only the refused event unprojected, quarantined from the fifth failure, got %+v (%v)", failure, backlog, err)
		}
		e.advance(t, analyticsMaxRetryDelay)
	}
	live := e.live(t, "security_events")
	for _, id := range healthy {
		if live[id] == 0 {
			t.Fatalf("expected %s delivered despite the refused event, analytics holds %v", id, live)
		}
	}
	if sent, err := e.store.DrainEventOutbox(ctx, 100); err != nil || sent != 1 {
		t.Fatalf("expected the event delivered once analytics accepts it, sent %d (%v)", sent, err)
	}
	if backlog, err := e.plain.EventAnalyticsBacklog(ctx); err != nil || backlog != (control.EventAnalyticsBacklog{}) {
		t.Fatalf("expected no backlog left, got %+v (%v)", backlog, err)
	}
}
