package clickhouse

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	clickhousego "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

func openAnalyticsDB(t *testing.T) (context.Context, *sql.DB) {
	t.Helper()
	dsn := testenv.Require(t, testenv.ClickHouseDSN)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	db, err := sql.Open("clickhouse", dsn)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrations.Apply(ctx, db, migrations.ClickHouse); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	return ctx, db
}

// generations stand in for the generations Postgres assigns; tests share a
// database, so each run starts past the previous ones.
var generations atomic.Int64

func nextGeneration() int64 {
	generations.CompareAndSwap(0, time.Now().UnixNano())
	return generations.Add(1)
}

func retractionOf(event control.ProjectedEvent) control.EventRetraction {
	return control.EventRetraction{Generation: event.Generation, ID: event.ID, Type: event.Type,
		ApplicationID: event.ApplicationID, EnvironmentID: event.EnvironmentID, OccurredAt: event.OccurredAt}
}

func countRows(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) uint64 {
	t.Helper()
	var count uint64
	if err := db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return count
}

// liveRows is what a read sees of an application in table.
func liveRows(t *testing.T, ctx context.Context, db *sql.DB, table string, appID string) uint64 {
	return countRows(t, ctx, db, fmt.Sprintf(`SELECT count() FROM %s FINAL WHERE application_id = ?`, table), appID)
}

// dataRows counts the data rows of an application stored in table, which
// FINAL would collapse or hide.
func dataRows(t *testing.T, ctx context.Context, db *sql.DB, table string, appID string) uint64 {
	return countRows(t, ctx, db, fmt.Sprintf(`SELECT count() FROM %s WHERE application_id = ? AND is_deleted = 0`, table), appID)
}

func tombstoneRows(t *testing.T, ctx context.Context, db *sql.DB, table string, appID string) uint64 {
	return countRows(t, ctx, db, fmt.Sprintf(`SELECT count() FROM %s WHERE application_id = ? AND is_deleted = 1`, table), appID)
}

// holdMerges stops background merges of tables until the test ends or merges
// them, so the physical rows a test counts are the ones it wrote. A
// retraction's lightweight delete is a mutation, which waits for merges to
// run again.
func holdMerges(t *testing.T, ctx context.Context, db *sql.DB, tables ...string) {
	t.Helper()
	for _, table := range tables {
		if _, err := db.ExecContext(ctx, `SYSTEM STOP MERGES `+table); err != nil {
			t.Fatalf("stop merges of %s: %v", table, err)
		}
		t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `SYSTEM START MERGES `+table) })
	}
}

func merge(t *testing.T, ctx context.Context, db *sql.DB, table string) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `SYSTEM START MERGES `+table); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `OPTIMIZE TABLE `+table+` FINAL`); err != nil {
		t.Fatalf("merge %s: %v", table, err)
	}
}

func projectionFixture(appID string, eventType string, offset time.Duration) control.ProjectedEvent {
	return control.ProjectedEvent{Generation: nextGeneration(), SecurityEvent: control.SecurityEvent{
		ID: fmt.Sprintf("evt_%s_%d", eventType, time.Now().UnixNano()), Type: eventType, ApplicationID: appID, EnvironmentID: "env_projection",
		AgentID: "agt_projection", Hook: "command", Algorithm: "command_userinput", Severity: "high", Message: "secret payload",
		Attributes: map[string]any{"latency_us": 10}, OccurredAt: time.Date(2026, 12, 19, 9, 0, 0, 123456000, time.UTC).Add(offset),
	}}
}

// A delivery that lands after the purge of its event finished is hidden by
// the tombstone the purge wrote, and its data row goes at the next merge or
// the next retraction: no deadline on the delivery is involved.
func TestAnalyticsIntegrationTombstoneHidesADataRowThatArrivesAfterIt(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	appID := fmt.Sprintf("app_late_%d", time.Now().UnixNano())
	mergedAway := projectionFixture(appID, "hook", 0)
	retractedAgain := projectionFixture(appID, "hook", time.Second)
	late := []control.ProjectedEvent{mergedAway, retractedAgain}
	retractions := []control.EventRetraction{retractionOf(mergedAway), retractionOf(retractedAgain)}

	if err := analytics.RetractEvents(ctx, retractions); err != nil {
		t.Fatalf("retract: %v", err)
	}
	holdMerges(t, ctx, db, "security_events", "hook_events")
	if err := analytics.ProjectEvents(ctx, late); err != nil {
		t.Fatalf("late delivery: %v", err)
	}
	for _, table := range []string{"security_events", "hook_events"} {
		if live := liveRows(t, ctx, db, table, appID); live != 0 {
			t.Fatalf("expected the tombstones to hide both late rows in %s, %d visible", table, live)
		}
		if data := dataRows(t, ctx, db, table, appID); data != 2 {
			t.Fatalf("expected both late data rows stored behind their tombstones in %s, got %d", table, data)
		}
	}
	if report, err := analytics.Observability(ctx, control.ObservabilityQuery{Scope: tenancy.All(), ApplicationID: appID}); err != nil {
		t.Fatal(err)
	} else if len(report.DetectionLatency.Items) != 0 {
		t.Fatalf("expected analytics to read the late rows as FINAL shows them, hidden, got %+v", report.DetectionLatency.Items)
	}

	for _, table := range []string{"security_events", "hook_events"} {
		if _, err := db.ExecContext(ctx, `SYSTEM START MERGES `+table); err != nil {
			t.Fatal(err)
		}
	}
	if err := analytics.RetractEvents(ctx, retractions[1:]); err != nil {
		t.Fatalf("retract again: %v", err)
	}
	for _, table := range []string{"security_events", "hook_events"} {
		if data := countRows(t, ctx, db, fmt.Sprintf(`SELECT count() FROM %s WHERE generation = ? AND is_deleted = 0`, table), retractedAgain.Generation); data != 0 {
			t.Fatalf("expected the second retraction to drop its late row from %s at once, %d left", table, data)
		}
		merge(t, ctx, db, table)
		if data := dataRows(t, ctx, db, table, appID); data != 0 {
			t.Fatalf("expected the merge to drop the late row behind its tombstone in %s, %d left", table, data)
		}
		if tombstones := tombstoneRows(t, ctx, db, table, appID); tombstones != 2 {
			t.Fatalf("expected both tombstones to stay in %s after the merge, got %d", table, tombstones)
		}
	}
}

// A worker that crashed after its insert and before marking the event
// projected leaves the event to another replica, which projects it again:
// reads see one event, and an ordinary merge keeps one row.
func TestAnalyticsIntegrationProjectingAGenerationTwiceLeavesOneEvent(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	holdMerges(t, ctx, db, "performance_events")
	appID := fmt.Sprintf("app_twice_%d", time.Now().UnixNano())
	event := projectionFixture(appID, "performance", 0)
	first := NewAnalytics(db, func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) })
	second := NewAnalytics(db, func() time.Time { return time.Date(2026, 12, 19, 10, 5, 0, 0, time.UTC) })
	other := projectionFixture(appID, "attack", time.Second)
	if err := first.ProjectEvents(ctx, []control.ProjectedEvent{event}); err != nil {
		t.Fatal(err)
	}
	if err := second.ProjectEvents(ctx, []control.ProjectedEvent{other, event}); err != nil {
		t.Fatal(err)
	}
	if data := dataRows(t, ctx, db, "performance_events", appID); data != 2 {
		t.Fatalf("expected the two deliveries stored as two rows before a merge, got %d", data)
	}
	if live := liveRows(t, ctx, db, "performance_events", appID); live != 1 {
		t.Fatalf("expected reads to see the redelivered event once in performance_events, got %d", live)
	}
	if live := liveRows(t, ctx, db, "security_events", appID); live != 2 {
		t.Fatalf("expected reads to see two events in security_events, got %d", live)
	}
	report, err := first.Observability(ctx, control.ObservabilityQuery{Scope: tenancy.All(), ApplicationID: appID})
	if err != nil {
		t.Fatal(err)
	}
	if items := report.AgentOverhead.Items; len(items) != 1 || items[0].Samples != 1 {
		t.Fatalf("expected one performance sample for the redelivered event, got %+v", items)
	}
	merge(t, ctx, db, "performance_events")
	if data := dataRows(t, ctx, db, "performance_events", appID); data != 1 {
		t.Fatalf("expected a merge to keep one row of the generation, got %d", data)
	}
}

// Every analytics read of an event table sees what FINAL shows: a
// redelivered generation counts once, and a delivery that lands after its
// retraction counts not at all, in each dataset and in the maximum CPU.
func TestAnalyticsIntegrationObservabilityReadsWhatFinalShows(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	appID := fmt.Sprintf("app_final_%d", time.Now().UnixNano())
	performance := func(offset time.Duration, cpu float64) control.ProjectedEvent {
		event := projectionFixture(appID, "performance", offset)
		event.PolicyID, event.PolicyVersion = "pol_final", 1
		event.Attributes = map[string]any{"cpu_overhead_pct": cpu, "hook_latency_p95_us": 90, "rule_eval_p95_us": 40}
		return event
	}
	live := []control.ProjectedEvent{performance(0, 2), projectionFixture(appID, "attack", time.Second)}
	late := []control.ProjectedEvent{performance(2*time.Second, 90), projectionFixture(appID, "attack", 3*time.Second)}
	late[1].Attributes = map[string]any{"latency_us": 9000}
	if err := analytics.RetractEvents(ctx, []control.EventRetraction{retractionOf(late[0]), retractionOf(late[1])}); err != nil {
		t.Fatal(err)
	}
	holdMerges(t, ctx, db, "security_events", "performance_events")
	for _, batch := range [][]control.ProjectedEvent{live, live, late} {
		if err := analytics.ProjectEvents(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	if data := dataRows(t, ctx, db, "performance_events", appID); data != 3 {
		t.Fatalf("expected two deliveries and a late row stored unmerged, got %d rows", data)
	}
	report, err := analytics.Observability(ctx, control.ObservabilityQuery{Scope: tenancy.All(), ApplicationID: appID})
	if err != nil {
		t.Fatal(err)
	}
	if items := report.DetectionLatency.Items; len(items) != 1 || items[0].Samples != 1 || items[0].MaxLatencyUS != 10 {
		t.Fatalf("expected the one live latency sample, got %+v", items)
	}
	if items := report.AgentOverhead.Items; len(items) != 1 || items[0].Samples != 1 || items[0].CPUOverheadPCT != 2 {
		t.Fatalf("expected the one live performance sample per agent, got %+v", items)
	}
	if items := report.PolicyPerformance.Items; len(items) != 1 || items[0].Samples != 1 || items[0].CPUOverheadPCT != 2 {
		t.Fatalf("expected the one live performance sample per policy, got %+v", items)
	}
	if cpu := report.MaxAgentCPUOverheadPCT; cpu == nil || *cpu != 2 {
		t.Fatalf("expected the maximum CPU of the live sample, got %v", cpu)
	}
}

// A retraction names a generation, so a late retraction of an event's first
// copy leaves a copy accepted later under the same id alone.
func TestAnalyticsIntegrationRetractionLeavesALaterGenerationOfTheIdAlone(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	appID := fmt.Sprintf("app_replay_%d", time.Now().UnixNano())
	first := projectionFixture(appID, "crash", 0)
	replay := first
	replay.Generation = nextGeneration()
	replay.Message = "replayed"
	if err := analytics.ProjectEvents(ctx, []control.ProjectedEvent{first}); err != nil {
		t.Fatal(err)
	}
	if err := analytics.RetractEvents(ctx, []control.EventRetraction{retractionOf(first)}); err != nil {
		t.Fatal(err)
	}
	if err := analytics.ProjectEvents(ctx, []control.ProjectedEvent{replay}); err != nil {
		t.Fatal(err)
	}
	if err := analytics.RetractEvents(ctx, []control.EventRetraction{retractionOf(first)}); err != nil {
		t.Fatalf("a stale retraction: %v", err)
	}
	for _, table := range []string{"security_events", "crash_events"} {
		var message string
		var generation int64
		if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT message, generation FROM %s FINAL WHERE application_id = ?`, table), appID).Scan(&message, &generation); err != nil {
			t.Fatalf("expected the replayed copy alone in %s: %v", table, err)
		}
		if message != "replayed" || generation != replay.Generation {
			t.Fatalf("expected the replayed copy in %s, got %q generation %d", table, message, generation)
		}
	}
}

// Every write states its insert settings rather than inheriting the server's
// (which default to async inserts on this server), and waits for the rows to
// be stored either way. The query log, read for the write's own query id,
// shows what the server ran; it lists only settings that differ from the
// server's default, so an absent one ran with the default.
func TestAnalyticsIntegrationWritesStateTheirInsertSettings(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	appID := fmt.Sprintf("app_settings_%d", time.Now().UnixNano())
	for _, tc := range []struct {
		name  string
		async bool
		write func(context.Context, *Analytics) error
		want  string
	}{
		{"projection, async off", false, func(ctx context.Context, a *Analytics) error {
			return a.ProjectEvents(ctx, []control.ProjectedEvent{projectionFixture(appID, "attack", 0)})
		}, "0"},
		{"projection, async on", true, func(ctx context.Context, a *Analytics) error {
			return a.ProjectEvents(ctx, []control.ProjectedEvent{projectionFixture(appID, "attack", time.Second)})
		}, "1"},
		{"retraction, async on", true, func(ctx context.Context, a *Analytics) error {
			return a.RetractEvents(ctx, []control.EventRetraction{retractionOf(projectionFixture(appID, "attack", 2*time.Second))})
		}, "1"},
	} {
		queryID := fmt.Sprintf("%s-%d", appID, time.Now().UnixNano())
		if err := tc.write(clickhousego.Context(ctx, clickhousego.WithQueryID(queryID)), NewAnalytics(db, time.Now).WithAsyncInsert(tc.async)); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, err := db.ExecContext(ctx, `SYSTEM FLUSH LOGS`); err != nil {
			t.Fatalf("flush logs: %v", err)
		}
		var inserts uint64
		var async, wait string
		if err := db.QueryRowContext(ctx, `
			SELECT count(), any(Settings['async_insert']), any(Settings['wait_for_async_insert']) FROM system.query_log
			WHERE query_id = ? AND type = 'QueryFinish' AND query_kind = 'Insert'`, queryID).Scan(&inserts, &async, &wait); err != nil {
			t.Fatalf("%s: read the query log: %v", tc.name, err)
		}
		async, wait = cmp.Or(async, serverDefault(t, ctx, db, "async_insert")), cmp.Or(wait, serverDefault(t, ctx, db, "wait_for_async_insert"))
		if inserts == 0 || async != tc.want || wait != "1" {
			t.Fatalf("%s: expected inserts logged with async_insert=%s and wait_for_async_insert=1, got %d inserts with %q and %q", tc.name, tc.want, inserts, async, wait)
		}
	}
}

func serverDefault(t *testing.T, ctx context.Context, db *sql.DB, name string) string {
	t.Helper()
	var value string
	if err := db.QueryRowContext(ctx, `SELECT default FROM system.settings WHERE name = ?`, name).Scan(&value); err != nil {
		t.Fatalf("default of %s: %v", name, err)
	}
	return value
}

// A replica from before the projection names no generation in its inserts;
// the table refuses them rather than keep a row no tombstone can reach.
func TestAnalyticsIntegrationInsertWithoutAGenerationIsRefused(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	appID := fmt.Sprintf("app_old_%d", time.Now().UnixNano())
	for _, table := range []string{"security_events", "hook_events", "performance_events", "crash_events"} {
		_, err := db.ExecContext(clickhousego.Context(ctx, clickhousego.WithSettings(clickhousego.Settings{"async_insert": 0})),
			fmt.Sprintf(`INSERT INTO %s (id, application_id, environment_id, agent_id, attributes_json, occurred_at) VALUES (?, ?, ?, ?, ?, ?)`, table),
			"evt_old", appID, "env_old", "agt_old", "{}", time.Now().UTC())
		if err == nil {
			t.Fatalf("expected %s to refuse an insert without a generation", table)
		}
		if count := countRows(t, ctx, db, fmt.Sprintf(`SELECT count() FROM %s WHERE application_id = ?`, table), appID); count != 0 {
			t.Fatalf("expected no row in %s, got %d", table, count)
		}
	}
}

// Upgrading replaces the event tables: rows written before the projection have
// no generation and may include purged events, so none survives; Postgres
// re-projects what it still holds.
func TestAnalyticsIntegrationUpgradeLeavesNoRowFromBeforeTheProjection(t *testing.T) {
	ctx, shared := openAnalyticsDB(t)
	name := fmt.Sprintf("upgrade_%d", time.Now().UnixNano())
	if _, err := shared.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = shared.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name) })
	dsn, err := url.Parse(os.Getenv("OHMYRASP_CLICKHOUSE_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	query := dsn.Query()
	query.Set("database", name)
	dsn.RawQuery = query.Encode()
	db, err := sql.Open("clickhouse", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	all, err := migrations.List(migrations.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	first := slices.IndexFunc(all, func(m migrations.Migration) bool {
		return strings.Contains(m.Name, "project_security_events_by_generation")
	})
	if first < 0 {
		t.Fatal("projection migration not found")
	}
	run := func(batch []migrations.Migration) {
		for _, migration := range batch {
			if _, err := db.ExecContext(ctx, migration.SQL); err != nil {
				t.Fatalf("%s: %v", migration.Name, err)
			}
		}
	}
	run(all[:first])
	for _, table := range []string{"security_events", "hook_events", "performance_events", "crash_events"} {
		if _, err := db.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %s (id, application_id, environment_id, agent_id, attributes_json, occurred_at) VALUES ('evt_purged_before', 'app', 'env', 'agt', '{"secret":1}', now64(3))`, table)); err != nil {
			t.Fatalf("seed %s: %v", table, err)
		}
	}
	run(all[first:])
	for _, table := range []string{"security_events", "hook_events", "performance_events", "crash_events"} {
		if count := countRows(t, ctx, db, `SELECT count() FROM `+table); count != 0 {
			t.Fatalf("expected no row from before the projection in %s, got %d", table, count)
		}
		var engine string
		if err := db.QueryRowContext(ctx, `SELECT engine_full FROM system.tables WHERE database = ? AND name = ?`, name, table).Scan(&engine); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(engine, "ReplacingMergeTree(row_version, is_deleted)") || !strings.Contains(engine, "ORDER BY (application_id, environment_id, occurred_at, generation)") {
			t.Fatalf("expected %s keyed by generation, got %s", table, engine)
		}
	}
}
