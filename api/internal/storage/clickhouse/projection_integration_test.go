package clickhouse

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// openAnalyticsDB is a migrated ClickHouse database of the test's own: a
// rebuild replaces whole months, which would reach other tests' rows in a
// shared database.
func openAnalyticsDB(t *testing.T) (context.Context, *sql.DB) {
	t.Helper()
	db := openScratchDatabase(t)
	if err := migrations.ApplyClickHouseUpTo(t.Context(), db, migrations.Latest); err != nil {
		t.Fatalf("apply clickhouse migrations: %v", err)
	}
	return t.Context(), db
}

// projectedMonths writes events the way the reconciler does: it keeps every
// event it was given and replaces each month they fall in with all of that
// month's events.
type projectedMonths struct {
	analytics *Analytics
	months    map[control.EventMonth][]control.ProjectedEvent
}

func newProjectedMonths(analytics *Analytics) *projectedMonths {
	return &projectedMonths{analytics: analytics, months: map[control.EventMonth][]control.ProjectedEvent{}}
}

func (p *projectedMonths) add(ctx context.Context, events ...control.SecurityEvent) error {
	touched := map[control.EventMonth]bool{}
	for _, event := range events {
		month := event.OccurredAt.Month()
		p.months[month] = append(p.months[month], control.ProjectEvent(event))
		touched[month] = true
	}
	for month := range touched {
		if err := p.analytics.ReplaceEventMonth(ctx, month, eventsOf(p.months[month])); err != nil {
			return err
		}
	}
	return nil
}

func eventsOf(events []control.ProjectedEvent) func(func(control.ProjectedEvent, error) bool) {
	return func(yield func(control.ProjectedEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

// The migrated tables hold exactly the columns the projection lists, so no
// column outside the list (an event's message, attributes or stack trace)
// exists for anything to write.
func TestProjectionTablesHoldExactlyTheListedColumns(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	for _, table := range projection {
		rows, err := db.QueryContext(ctx, `SELECT name FROM system.columns WHERE database = currentDatabase() AND table = ? ORDER BY name`, table.name)
		if err != nil {
			t.Fatal(err)
		}
		var migrated []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			migrated = append(migrated, name)
		}
		rows.Close()
		var listed []string
		for _, column := range table.allColumns() {
			listed = append(listed, column.name)
		}
		slices.Sort(listed)
		if !slices.Equal(migrated, listed) {
			t.Fatalf("%s: migrated columns %v, listed %v", table.name, migrated, listed)
		}
	}
	var others []string
	rows, err := db.QueryContext(ctx, `SELECT name FROM system.tables WHERE database = currentDatabase() AND name LIKE '%_events%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		others = append(others, name)
	}
	if want := []string{"performance_events", "security_events"}; !slices.Equal(others, want) {
		t.Fatalf("expected only the projected event tables %v, found %v", want, others)
	}
}

// Replacing a month leaves exactly the events it was given in that month, in
// every table, whatever the month held before, and no other month changes.
func TestReplaceEventMonthLeavesExactlyTheMonthsEvents(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	at := func(month time.Month, day int) control.EventTime {
		return control.MustEventTime(time.Date(2026, month, day, 12, 0, 0, 0, time.UTC))
	}
	attack := control.ProjectedEvent{Type: "attack", ApplicationID: "app", OccurredAt: at(5, 2)}
	perf := control.ProjectedEvent{Type: "performance", ApplicationID: "app", OccurredAt: at(5, 3)}
	june := control.ProjectedEvent{Type: "performance", ApplicationID: "app", OccurredAt: at(6, 1)}
	may := attack.OccurredAt.Month()
	count := func(table string, month control.EventMonth) uint64 {
		t.Helper()
		var n uint64
		if err := db.QueryRowContext(ctx, `SELECT count() FROM `+table+` WHERE month = ?`, month.Partition()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := analytics.ReplaceEventMonth(ctx, june.OccurredAt.Month(), eventsOf([]control.ProjectedEvent{june})); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		events            []control.ProjectedEvent
		security, perfRow uint64
	}{
		{[]control.ProjectedEvent{attack, perf}, 2, 1},
		{[]control.ProjectedEvent{attack, perf}, 2, 1},
		{[]control.ProjectedEvent{attack}, 1, 0},
		{nil, 0, 0},
	} {
		if err := analytics.ReplaceEventMonth(ctx, may, eventsOf(step.events)); err != nil {
			t.Fatal(err)
		}
		if got := [2]uint64{count("security_events", may), count("performance_events", may)}; got != [2]uint64{step.security, step.perfRow} {
			t.Fatalf("after replacing May with %d events: security_events, performance_events = %v, want %v", len(step.events), got, [2]uint64{step.security, step.perfRow})
		}
		if count("performance_events", june.OccurredAt.Month()) != 1 {
			t.Fatal("replacing May changed June")
		}
	}
	if err := analytics.ReplaceEventMonth(ctx, may, eventsOf([]control.ProjectedEvent{june})); err == nil {
		t.Fatal("expected an event of another month refused")
	}
}

// Detection latency reads the typed latency column: an event that reported
// no latency is no sample, one that reported zero is.
func TestDetectionLatencyReadsTheTypedColumn(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	at := control.MustEventTime(time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC))
	events := []control.SecurityEvent{
		{Type: "attack", ApplicationID: "app", Hook: "sql", OccurredAt: at, Attributes: map[string]any{"latency_us": float64(0)}},
		{Type: "attack", ApplicationID: "app", Hook: "sql", OccurredAt: at, Attributes: map[string]any{"latency_us": float64(10)}},
		{Type: "attack", ApplicationID: "app", Hook: "sql", OccurredAt: at, Attributes: map[string]any{"latency_us": "10"}},
		{Type: "attack", ApplicationID: "app", Hook: "sql", OccurredAt: at},
	}
	if err := newProjectedMonths(analytics).add(ctx, events...); err != nil {
		t.Fatal(err)
	}
	var nulls uint64
	if err := db.QueryRowContext(ctx, `SELECT countIf(latency_us IS NULL) FROM security_events`).Scan(&nulls); err != nil || nulls != 2 {
		t.Fatalf("expected the two events without a numeric latency stored as NULL, got %d (%v)", nulls, err)
	}
	report, err := analytics.Observability(tenancy.WithScope(ctx, tenancy.Only("app")), control.ObservabilityQuery{ApplicationID: "app"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]control.HookLatency{}
	for _, item := range report.DetectionLatency.Items {
		got[item.Hook] = item
	}
	if want := (control.HookLatency{Hook: "sql", Samples: 2, AverageLatencyUS: 5, P50LatencyUS: 5, P95LatencyUS: 9, MaxLatencyUS: 10}); !maps.Equal(got, map[string]control.HookLatency{"sql": want}) {
		t.Fatalf("expected two samples, 0 and 10, got %#v", report.DetectionLatency.Items)
	}
}
