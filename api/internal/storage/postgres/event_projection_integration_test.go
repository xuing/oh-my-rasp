package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	chstore "github.com/ohmyrasp/control-plane/internal/storage/clickhouse"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

// openProjectionClickHouse creates a ClickHouse database of the test's own and
// migrates it: a rebuild replaces whole months, which would reach the rows of
// other tests in the database the DSN names.
func openProjectionClickHouse(t *testing.T) *sql.DB {
	t.Helper()
	dsn := testenv.Require(t, testenv.ClickHouseDSN)
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse clickhouse dsn: %v", err)
	}
	admin, err := sql.Open("clickhouse", dsn)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := fmt.Sprintf("projection_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(t.Context(), `CREATE DATABASE `+name); err != nil {
		t.Fatalf("create clickhouse database: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name) })
	query := parsed.Query()
	query.Set("database", name)
	parsed.RawQuery = query.Encode()
	db, err := sql.Open("clickhouse", parsed.String())
	if err != nil {
		t.Fatalf("open clickhouse database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrations.ApplyClickHouseUpTo(t.Context(), db, migrations.Latest); err != nil {
		t.Fatalf("apply clickhouse migrations: %v", err)
	}
	return db
}

// projectionEnv is a store whose analytics is a real ClickHouse database.
type projectionEnv struct {
	*eventReplicas
	store *Store
	ch    *sql.DB
}

func openProjectionEnv(t *testing.T) *projectionEnv {
	t.Helper()
	ch := openProjectionClickHouse(t)
	r := openEventReplicas(t)
	return &projectionEnv{eventReplicas: r, store: NewStore(r.plain.db, time.Now).WithEventAnalytics(chstore.NewAnalytics(ch, time.Now)), ch: ch}
}

// attack stores an attack that reported a detection latency.
func (e *projectionEnv) attack(t *testing.T, latency int) string {
	t.Helper()
	event := e.fixture.event("attack")
	event.Type, event.Attributes = "attack", map[string]any{"latency_us": latency}
	stored, err := e.store.IngestEvent(e.fixture.asAgent(t, e.store), event)
	if err != nil {
		t.Fatal(err)
	}
	return stored.ID
}

func (e *projectionEnv) reconcile(t *testing.T) int {
	t.Helper()
	rebuilt, err := e.store.ReconcileEventProjection(t.Context())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return rebuilt
}

// samples is how many detection latency samples analytics counts for the
// fixture's application.
func (e *projectionEnv) samples(t *testing.T) int {
	t.Helper()
	report, err := e.store.Observability(tenancy.WithScope(t.Context(), tenancy.Only(e.fixture.app.ID)), control.ObservabilityQuery{ApplicationID: e.fixture.app.ID})
	if err != nil || !report.DetectionLatency.Available {
		t.Fatalf("observability: %+v (%v)", report.DetectionLatency, err)
	}
	total := 0
	for _, item := range report.DetectionLatency.Items {
		total += item.Samples
	}
	return total
}

func unprojected(t *testing.T, store *Store) int {
	t.Helper()
	months, err := store.UnprojectedEventMonths(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return months
}

// A purge commits in Postgres alone; the purged event's counts leave
// ClickHouse with the next reconcile, which rebuilds its month.
func TestPostgresPurgedEventsCountsLeaveAnalyticsAfterAReconcile(t *testing.T) {
	e := openProjectionEnv(t)
	kept, purged := e.attack(t, 100), e.attack(t, 300)
	if rebuilt := e.reconcile(t); rebuilt != 1 || e.samples(t) != 2 {
		t.Fatalf("expected one month rebuilt with both samples, got %d months, %d samples", rebuilt, e.samples(t))
	}
	if _, err := e.store.DeleteEvents(e.admin.In(t.Context()), []string{purged}); err != nil {
		t.Fatal(err)
	}
	if unprojected(t, e.store) != 0 {
		t.Fatal("expected the recycle bin to change nothing analytics holds")
	}
	if ids, err := e.store.PurgeEvents(e.admin.In(t.Context()), []string{purged}); err != nil || len(ids) != 1 {
		t.Fatalf("purge: %v (%v)", ids, err)
	}
	if unprojected(t, e.store) != 1 {
		t.Fatal("expected the purge to leave its month unprojected")
	}
	if rebuilt := e.reconcile(t); rebuilt != 1 || e.samples(t) != 1 || unprojected(t, e.store) != 0 {
		t.Fatalf("expected the purged event's sample gone after the reconcile, got %d samples", e.samples(t))
	}
	if _, err := e.store.GetEvent(e.admin.In(t.Context()), kept); err != nil {
		t.Fatal(err)
	}
}

// Every write that changes what analytics reads leaves its month unprojected:
// an ingest, a batch, a purge and a cleanup.
func TestPostgresEveryEventWriteLeavesItsMonthUnprojected(t *testing.T) {
	r := openEventReplicas(t)
	store := r.withAnalytics()
	settle := func() {
		t.Helper()
		if _, err := store.ReconcileEventProjection(t.Context()); err != nil || unprojected(t, store) != 0 {
			t.Fatalf("reconcile: %v", err)
		}
	}
	old := control.MustEventTime(time.Date(2026, 3, 10, 9, 0, 0, 0, time.UTC))
	batch := r.fixture.event("batched")
	batch.ID, batch.OccurredAt = "client-1", old
	for _, write := range []struct {
		name string
		run  func() error
	}{
		{"ingest", func() error {
			_, err := store.IngestEvent(r.fixture.asAgent(t, store), r.fixture.event("single"))
			return err
		}},
		{"batch", func() error {
			_, err := store.IngestEventsBatch(r.fixture.asAgent(t, store), []control.SecurityEvent{batch})
			return err
		}},
		{"purge", func() error {
			ids := r.recycled(t, 1)
			_, err := store.PurgeEvents(r.admin.In(t.Context()), ids)
			return err
		}},
		{"cleanup", func() error {
			_, err := store.MaintenanceCleanup(r.admin.In(t.Context()), control.MaintenanceCleanupRequest{
				Before: old.Time().Add(time.Hour), ApplicationID: r.fixture.app.ID, IncludeEvents: true, Confirmation: control.CleanupConfirmation})
			return err
		}},
	} {
		settle()
		if err := write.run(); err != nil {
			t.Fatalf("%s: %v", write.name, err)
		}
		if unprojected(t, store) != 1 {
			t.Fatalf("%s: expected its month unprojected", write.name)
		}
	}
	settle()
	// The batch's March event was cleaned up and the recycled one purged:
	// the single ingest is all that is left.
	if held := r.analytics.count(r.fixture.app.ID); held != 1 {
		t.Fatalf("expected analytics to hold the one event left, got %d", held)
	}
}

// A write committed while a month is rebuilt is not in the snapshot the
// rebuild read, so the month stays unprojected, and the next reconcile
// brings it in.
func TestPostgresAWriteDuringARebuildLeavesTheMonthUnprojected(t *testing.T) {
	r := openEventReplicas(t)
	store := r.withAnalytics()
	r.fixture.ingest(t, store, "before")
	var once sync.Once
	r.analytics.during = func(control.EventMonth) {
		once.Do(func() { r.fixture.ingest(t, r.plain, "during") })
	}
	if rebuilt, err := store.ReconcileEventProjection(t.Context()); err != nil || rebuilt != 1 {
		t.Fatalf("reconcile: %d (%v)", rebuilt, err)
	}
	if held := r.analytics.count(r.fixture.app.ID); held != 1 || unprojected(t, store) != 1 {
		t.Fatalf("expected the rebuild to hold the event before it and leave the month unprojected, got %d events", held)
	}
	if rebuilt, err := store.ReconcileEventProjection(t.Context()); err != nil || rebuilt != 1 {
		t.Fatalf("reconcile: %d (%v)", rebuilt, err)
	}
	if held := r.analytics.count(r.fixture.app.ID); held != 2 || unprojected(t, store) != 0 {
		t.Fatalf("expected both events once the month is rebuilt again, got %d", held)
	}
}

// One replica reconciles at a time: while another holds the projection's
// lock, a reconcile rebuilds nothing and leaves the months to it.
func TestPostgresOneReplicaReconcilesAtATime(t *testing.T) {
	r := openEventReplicas(t)
	store := r.withAnalytics()
	r.fixture.ingest(t, store, "waiting")
	holder := beginEventLockHolder(t, store.db)
	if _, err := holder.tx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))`, eventProjectionLockClass); err != nil {
		t.Fatal(err)
	}
	if rebuilt, err := store.ReconcileEventProjection(t.Context()); err != nil || rebuilt != 0 || len(r.analytics.replaced) != 0 {
		t.Fatalf("expected nothing rebuilt while another replica reconciles, got %d (%v)", rebuilt, err)
	}
	if err := holder.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rebuilt, err := store.ReconcileEventProjection(t.Context()); err != nil || rebuilt != 1 {
		t.Fatalf("expected the month rebuilt once the lock is free, got %d (%v)", rebuilt, err)
	}
}

// The runbook's procedure after an inconsistent restore is two SQL files;
// this runs exactly those against real PostgreSQL and ClickHouse. Whatever
// ClickHouse held (here a month PostgreSQL never had, and a month it holds
// differently), the procedure and one reconcile leave analytics holding
// exactly the unpurged events.
const restoreProcedureDir = "../../../../deploy/restore/"

func TestPostgresRestoreProcedureRebuildsTheProjection(t *testing.T) {
	e := openProjectionEnv(t)
	e.attack(t, 100)
	purged := e.attack(t, 200)
	e.reconcile(t)
	if _, err := e.store.DeleteEvents(e.admin.In(t.Context()), []string{purged}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PurgeEvents(e.admin.In(t.Context()), []string{purged}); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	// A ClickHouse snapshot from before the purge, and from a month
	// PostgreSQL does not have.
	stale := chstore.NewAnalytics(e.ch, time.Now)
	now := control.MustEventTime(time.Now().UTC().Truncate(time.Microsecond))
	ghost := control.ProjectedEvent{Type: "attack", ApplicationID: e.fixture.app.ID, OccurredAt: now}
	latency := uint64(200)
	ghost.LatencyMicros = &latency
	twin := ghost
	twin.OccurredAt = control.MustEventTime(now.Time().AddDate(-2, 0, 0))
	for _, event := range []control.ProjectedEvent{ghost, twin} {
		if err := stale.ReplaceEventMonth(t.Context(), event.OccurredAt.Month(), func(yield func(control.ProjectedEvent, error) bool) { yield(event, nil) }); err != nil {
			t.Fatal(err)
		}
	}
	if e.samples(t) != 2 {
		t.Fatalf("expected the restored ClickHouse to disagree with PostgreSQL, got %d samples", e.samples(t))
	}
	for _, file := range []struct {
		name string
		db   *sql.DB
	}{{"rebuild-event-projection.clickhouse.sql", e.ch}, {"rebuild-event-projection.postgres.sql", e.plain.db}} {
		for _, statement := range procedureStatements(t, file.name) {
			if _, err := file.db.ExecContext(t.Context(), statement); err != nil {
				t.Fatalf("%s: %v", file.name, err)
			}
		}
	}
	if rebuilt := e.reconcile(t); rebuilt != 1 || e.samples(t) != 1 || unprojected(t, e.store) != 0 {
		t.Fatalf("expected analytics to hold exactly the one unpurged sample, got %d samples", e.samples(t))
	}
}

// The ClickHouse file empties exactly the tables of the projection: a table
// added to the projection without being added to it would keep rows from
// before a restore.
func TestPostgresRestoreProcedureNamesEveryProjectedTable(t *testing.T) {
	ch := openProjectionClickHouse(t)
	rows, err := ch.QueryContext(t.Context(), `SELECT table FROM system.columns WHERE database = currentDatabase() AND name = 'month' ORDER BY table`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var projected []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		projected = append(projected, table)
	}
	var truncated []string
	for _, statement := range procedureStatements(t, "rebuild-event-projection.clickhouse.sql") {
		fields := strings.Fields(statement)
		if len(fields) != 3 || !strings.EqualFold(fields[0]+" "+fields[1], "TRUNCATE TABLE") {
			t.Fatalf("expected the file to hold only TRUNCATE TABLE statements, found %q", statement)
		}
		truncated = append(truncated, fields[2])
	}
	slices.Sort(truncated)
	if !slices.Equal(projected, truncated) {
		t.Fatalf("projected tables %v, tables the procedure empties %v", projected, truncated)
	}
}

// procedureStatements splits a procedure file into its statements: the
// clients the runbook uses read the same file, with -- comments, as a script.
func procedureStatements(t *testing.T, name string) []string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(restoreProcedureDir, name))
	if err != nil {
		t.Fatalf("read the runbook's %s: %v", name, err)
	}
	var kept []string
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			kept = append(kept, line)
		}
	}
	var out []string
	for _, statement := range strings.Split(strings.Join(kept, "\n"), ";") {
		if strings.TrimSpace(statement) != "" {
			out = append(out, statement)
		}
	}
	return out
}
