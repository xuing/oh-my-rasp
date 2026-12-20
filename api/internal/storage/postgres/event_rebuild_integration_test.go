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
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	chstore "github.com/ohmyrasp/control-plane/internal/storage/clickhouse"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// The runbook's rebuild of the event projection is two SQL files; these tests
// run exactly those files against real PostgreSQL and ClickHouse.
const rebuildProcedureDir = "../../../../deploy/restore/"

var eventProjectionTables = []string{"security_events", "hook_events", "performance_events", "crash_events"}

// openRebuildClickHouse creates a ClickHouse database of the test's own and
// migrates it: the procedure empties the event tables, which the tests of
// other packages share in the database the DSN names.
func openRebuildClickHouse(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("OHMYRASP_CLICKHOUSE_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_CLICKHOUSE_TEST_DSN to run clickhouse integration tests")
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse clickhouse dsn: %v", err)
	}
	admin, err := sql.Open("clickhouse", dsn)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := fmt.Sprintf("rebuild_%d", time.Now().UnixNano())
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
	if err := migrations.Apply(t.Context(), db, migrations.ClickHouse); err != nil {
		t.Fatalf("apply clickhouse migrations: %v", err)
	}
	return db
}

func readProcedure(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(rebuildProcedureDir, name))
	if err != nil {
		t.Fatalf("read the runbook's %s: %v", name, err)
	}
	return string(body)
}

// statements splits a procedure file into its statements: the clients the
// runbook uses read the same file, with -- comments, as a script.
func statements(script string) []string {
	var kept []string
	for _, line := range strings.Split(script, "\n") {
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

type rebuildEnv struct {
	*eventReplicas
	store *Store
	// clickhouse is the real analytics connection; the embedded replicas'
	// fake is not used.
	clickhouse *chstore.Analytics
	ch         *sql.DB
}

func openRebuildEnv(t *testing.T) *rebuildEnv {
	t.Helper()
	ch := openRebuildClickHouse(t)
	r := openEventReplicas(t)
	analytics := chstore.NewAnalytics(ch, time.Now)
	return &rebuildEnv{eventReplicas: r, store: NewStore(r.plain.db, time.Now).WithEventAnalytics(analytics), clickhouse: analytics, ch: ch}
}

// ingestAs stores an event of a type and delivers it, like an ingest does.
func (e *rebuildEnv) ingestAs(t *testing.T, eventType string, message string) string {
	t.Helper()
	event := e.fixture.event(message)
	event.Type = eventType
	if eventType != "hook" {
		event.Hook = ""
	}
	stored, err := e.store.IngestEvent(t.Context(), event)
	if err != nil {
		t.Fatalf("ingest %s: %v", eventType, err)
	}
	return stored.ID
}

// unpurged is the id and generation of every event PostgreSQL still holds.
func (e *rebuildEnv) unpurged(t *testing.T) map[string]int64 {
	t.Helper()
	rows, err := e.plain.db.QueryContext(t.Context(), `SELECT id, generation FROM event_ingest_outbox WHERE purged_at IS NULL`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	held := map[string]int64{}
	for rows.Next() {
		var id string
		var generation int64
		if err := rows.Scan(&id, &generation); err != nil {
			t.Fatal(err)
		}
		held[id] = generation
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return held
}

// live is what reads of a table see: id and generation of every row under
// FINAL that is not a tombstone.
func (e *rebuildEnv) live(t *testing.T, table string) map[string]int64 {
	t.Helper()
	rows, err := e.ch.QueryContext(t.Context(), `SELECT id, generation FROM `+table+` FINAL WHERE is_deleted = 0`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	live := map[string]int64{}
	for rows.Next() {
		var id string
		var generation int64
		if err := rows.Scan(&id, &generation); err != nil {
			t.Fatal(err)
		}
		live[id] = generation
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return live
}

func (e *rebuildEnv) physicalRows(t *testing.T) uint64 {
	t.Helper()
	var total uint64
	for _, table := range eventProjectionTables {
		var count uint64
		if err := e.ch.QueryRowContext(t.Context(), `SELECT count() FROM `+table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		total += count
	}
	return total
}

func (e *rebuildEnv) drain(t *testing.T) int {
	t.Helper()
	total := 0
	for {
		drained, err := e.store.DrainEventOutbox(t.Context(), 100)
		if err != nil {
			t.Fatalf("drain: %v", err)
		}
		if drained == 0 {
			return total
		}
		total += drained
	}
}

func (e *rebuildEnv) runProcedure(t *testing.T) {
	t.Helper()
	for _, statement := range statements(readProcedure(t, "rebuild-event-projection.clickhouse.sql")) {
		if _, err := e.ch.ExecContext(t.Context(), statement); err != nil {
			t.Fatalf("clickhouse step: %v\n%s", err, statement)
		}
	}
	// psql --single-transaction runs the file in one transaction.
	tx, err := e.plain.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	for _, statement := range statements(readProcedure(t, "rebuild-event-projection.postgres.sql")) {
		if _, err := tx.ExecContext(t.Context(), statement); err != nil {
			t.Fatalf("postgres step: %v\n%s", err, statement)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (e *rebuildEnv) assertProjectionIsExactly(t *testing.T, want map[string]int64, types map[string]string) {
	t.Helper()
	for _, table := range eventProjectionTables {
		expected := map[string]int64{}
		for id, generation := range want {
			if table == "security_events" || table == types[id]+"_events" {
				expected[id] = generation
			}
		}
		if got := e.live(t, table); !mapsEqual(got, expected) {
			t.Fatalf("%s under FINAL holds %v, want exactly the unpurged events %v", table, got, expected)
		}
	}
}

func mapsEqual(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Snapshots of PostgreSQL and ClickHouse taken at different moments, or a
// ClickHouse that was replaced by an empty one, leave the projection out of
// step: analytics holds a generation PostgreSQL will allocate again, a purged
// event whose tombstone the snapshot predates, and lacks an event PostgreSQL
// has marked projected. Running the runbook's two files and letting the
// outbox worker finish leaves analytics holding exactly the events PostgreSQL
// holds, each under its own generation.
func TestPostgresRebuildProjectsExactlyTheUnpurgedEventsAfterAnInconsistentRestore(t *testing.T) {
	ctx := t.Context()
	e := openRebuildEnv(t)

	types := map[string]string{}
	for _, eventType := range []string{"hook", "performance", "crash", "security"} {
		types[e.ingestAs(t, eventType, "kept "+eventType)] = eventType
	}
	lost := e.ingestAs(t, "hook", "settled but missing from the restored clickhouse")
	types[lost] = "hook"
	purged := e.ingestAs(t, "crash", "purged before the restore point")
	if changed, err := e.store.DeleteEvents(ctx, e.adminID, []string{purged}); err != nil || len(changed) != 1 {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	if changed, err := e.store.PurgeEvents(ctx, e.adminID, []string{purged}); err != nil || len(changed) != 1 {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
	// An event whose delivery is claimed by a replica that is gone, with a
	// lease that has not run out: the claim must not hold the rebuild back.
	stranded := e.fixture.ingest(t, e.plain, "claimed by a replica that no longer exists")
	types[stranded] = "hook"
	if claimed, err := e.store.claimEventOutbox(ctx, "replica-gone:claim", 10, time.Hour); err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v (%v)", claimed, err)
	}
	if e.drain(t) != 0 {
		t.Fatal("expected the claimed event to be left alone before the rebuild")
	}
	// Its writes to the old ClickHouse failed alone often enough to quarantine it.
	if _, err := e.plain.db.ExecContext(ctx, `UPDATE event_ingest_outbox SET projection_attempts = $2 WHERE id = $1`, stranded, analyticsQuarantineAttempts); err != nil {
		t.Fatal(err)
	}
	e.assertProjectionIsExactly(t, withoutKey(e.unpurged(t), stranded), types)

	// The inconsistent state. The generation the restored sequence would hand
	// out next is also in ClickHouse, under an event PostgreSQL does not know.
	var next int64
	if err := e.plain.db.QueryRowContext(ctx, `SELECT COALESCE(max(generation), 0) + 1 FROM event_ingest_outbox`).Scan(&next); err != nil {
		t.Fatal(err)
	}
	ghost := control.ProjectedEvent{Generation: next, SecurityEvent: control.SecurityEvent{
		ID: "evt_written_after_the_postgres_snapshot", Type: "hook", ApplicationID: e.fixture.app.ID, EnvironmentID: e.fixture.env.ID,
		AgentID: e.fixture.agent.ID, Hook: "sql", Algorithm: "sql_injection", Severity: "low", Message: "ghost",
		Attributes: map[string]any{}, OccurredAt: time.Now().UTC(),
	}}
	if err := e.clickhouse.ProjectEvents(ctx, []control.ProjectedEvent{ghost}); err != nil {
		t.Fatal(err)
	}
	var purgedGeneration int64
	var purgedAt time.Time
	if err := e.plain.db.QueryRowContext(ctx, `SELECT generation, occurred_at FROM event_ingest_outbox WHERE id = $1`, purged).Scan(&purgedGeneration, &purgedAt); err != nil {
		t.Fatal(err)
	}
	for _, table := range eventProjectionTables {
		if _, err := e.ch.ExecContext(ctx, `DELETE FROM `+table+` WHERE generation = ? OR id = ? SETTINGS lightweight_deletes_sync = 2`, purgedGeneration, lost); err != nil {
			t.Fatal(err)
		}
	}
	resurrected := control.ProjectedEvent{Generation: purgedGeneration, SecurityEvent: control.SecurityEvent{
		ID: purged, Type: "crash", ApplicationID: e.fixture.app.ID, EnvironmentID: e.fixture.env.ID, AgentID: e.fixture.agent.ID,
		Severity: "low", Message: "purged event back from an older snapshot", Attributes: map[string]any{}, OccurredAt: purgedAt.UTC(),
	}}
	if err := e.clickhouse.ProjectEvents(ctx, []control.ProjectedEvent{resurrected}); err != nil {
		t.Fatal(err)
	}
	if got := e.live(t, "security_events"); got[ghost.ID] == 0 || got[purged] == 0 || got[lost] != 0 {
		t.Fatalf("expected the fixture to be inconsistent, security_events holds %v", got)
	}

	e.runProcedure(t)

	if rows := e.physicalRows(t); rows != 0 {
		t.Fatalf("expected the event tables empty after the procedure, found %d rows", rows)
	}
	var unprojected, claimed int
	if err := e.plain.db.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE projected_at IS NULL), count(*) FILTER (WHERE claimed_by IS NOT NULL OR lease_until IS NOT NULL)
		FROM event_ingest_outbox WHERE purged_at IS NULL`).Scan(&unprojected, &claimed); err != nil {
		t.Fatal(err)
	}
	if want := len(e.unpurged(t)); unprojected != want || claimed != 0 {
		t.Fatalf("expected all %d unpurged events unprojected and unclaimed, got %d unprojected and %d claimed", want, unprojected, claimed)
	}
	if backlog, err := e.plain.EventAnalyticsBacklog(ctx); err != nil || backlog.QuarantinedProjections != 0 {
		t.Fatalf("expected attempts against the old ClickHouse forgotten, got %+v (%v)", backlog, err)
	}

	if drained := e.drain(t); drained != len(e.unpurged(t)) {
		t.Fatalf("expected the worker to project all %d unpurged events, projected %d", len(e.unpurged(t)), drained)
	}
	e.assertProjectionIsExactly(t, e.unpurged(t), types)
	if backlog, err := e.plain.EventAnalyticsBacklog(ctx); err != nil || backlog.Unprojected != 0 || backlog.QuarantinedProjections != 0 {
		t.Fatalf("expected nothing left to project, got %+v (%v)", backlog, err)
	}

	// The generation the ghost held now belongs to a new event, and
	// retracting it takes nothing else with it.
	again := e.ingestAs(t, "hook", "allocated after the rebuild")
	types[again] = "hook"
	if generation := e.unpurged(t)[again]; generation <= purgedGeneration {
		t.Fatalf("expected a generation beyond the purged event's, got %d", generation)
	}
	if changed, err := e.store.DeleteEvents(ctx, e.adminID, []string{again}); err != nil || len(changed) != 1 {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	if changed, err := e.store.PurgeEvents(ctx, e.adminID, []string{again}); err != nil || len(changed) != 1 {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
	e.assertProjectionIsExactly(t, e.unpurged(t), types)
}

// The tables the procedure empties are every analytics table the outbox
// projects into: a table added to the projection without being added to the
// procedure would keep rows no worker writes again.
func TestPostgresRebuildProcedureNamesEveryProjectedTable(t *testing.T) {
	ch := openRebuildClickHouse(t)
	rows, err := ch.QueryContext(t.Context(), `SELECT table FROM system.columns WHERE database = currentDatabase() AND name = 'generation' ORDER BY table`)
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
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var truncated []string
	for _, statement := range statements(readProcedure(t, "rebuild-event-projection.clickhouse.sql")) {
		fields := strings.Fields(statement)
		if len(fields) != 3 || !strings.EqualFold(fields[0]+" "+fields[1], "TRUNCATE TABLE") {
			t.Fatalf("expected the file to hold only TRUNCATE TABLE statements, found %q", statement)
		}
		truncated = append(truncated, fields[2])
	}
	slices.Sort(truncated)
	if !slices.Equal(projected, truncated) {
		t.Fatalf("tables with a generation column %v, tables the procedure empties %v", projected, truncated)
	}
}

func withoutKey(m map[string]int64, key string) map[string]int64 {
	out := map[string]int64{}
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}
