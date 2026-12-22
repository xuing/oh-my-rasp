package clickhouse

import (
	"context"
	"fmt"
	"iter"
	"strings"

	clickhousego "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
)

// The event projection is everything analytics holds about events, and this
// file is its one list: each table below holds the dimensions and measures
// one dataset reads, and nothing else ever reaches ClickHouse. Postgres is the
// record. Analytics is rebuilt from it a month at a time (ReplaceEventMonth),
// so a purged event leaves analytics with the next rebuild of its month, and
// its content was never here.

// projectedColumn is a column of a projected table and how an event fills it.
type projectedColumn struct {
	name  string
	value func(control.ProjectedEvent) any
}

// projectedTable is a table of the projection: which events it holds, and
// what it holds of each beyond the key every table shares.
type projectedTable struct {
	name    string
	holds   func(control.ProjectedEvent) bool
	columns []projectedColumn
}

// projectionKey is what every projected table is partitioned and ordered by:
// the event's month (YYYYMM), its time in Unix microseconds, and its scope.
var projectionKey = []projectedColumn{
	{"month", func(e control.ProjectedEvent) any { return e.OccurredAt.Month().Partition() }},
	{"occurred_at", func(e control.ProjectedEvent) any { return e.OccurredAt.UnixMicro() }},
	{"application_id", func(e control.ProjectedEvent) any { return e.ApplicationID }},
	{"environment_id", func(e control.ProjectedEvent) any { return e.EnvironmentID }},
}

var projection = []projectedTable{
	{
		// detection_latency: every event, with the latency it reported.
		name:  "security_events",
		holds: func(control.ProjectedEvent) bool { return true },
		columns: []projectedColumn{
			{"hook", func(e control.ProjectedEvent) any { return e.Hook }},
			{"latency_us", func(e control.ProjectedEvent) any { return nullable(e.LatencyMicros) }},
		},
	},
	{
		// agent_overhead and policy_performance: performance samples.
		name:  "performance_events",
		holds: func(e control.ProjectedEvent) bool { return e.Type == "performance" },
		columns: []projectedColumn{
			{"agent_id", func(e control.ProjectedEvent) any { return e.AgentID }},
			{"policy_id", func(e control.ProjectedEvent) any { return e.PolicyID }},
			{"policy_version", func(e control.ProjectedEvent) any { return uint32(max(e.PolicyVersion, 0)) }},
			{"cpu_overhead_pct", func(e control.ProjectedEvent) any { return nullable(e.CPUOverheadPct) }},
			{"memory_overhead_bytes", func(e control.ProjectedEvent) any { return nullable(e.MemoryOverheadBytes) }},
			{"hook_latency_p95_us", func(e control.ProjectedEvent) any { return nullable(e.HookLatencyP95Micros) }},
			{"rule_eval_p95_us", func(e control.ProjectedEvent) any { return nullable(e.RuleEvalP95Micros) }},
		},
	},
}

func (t projectedTable) allColumns() []projectedColumn {
	return append(append([]projectedColumn{}, projectionKey...), t.columns...)
}

// staging is the table a rebuild fills before it swaps the month in.
func (t projectedTable) staging() string { return t.name + "_rebuild" }

// rebuildBatchRows is how many rows a rebuild sends to ClickHouse at once.
const rebuildBatchRows = 50_000

// stagedRows sends a table's rows of a rebuild to its staging table in
// batches, and counts them.
type stagedRows struct {
	table projectedTable
	query string
	rows  [][]any
	sent  int
}

func (s *stagedRows) add(ctx context.Context, a *Analytics, event control.ProjectedEvent) error {
	columns := s.table.allColumns()
	row := make([]any, len(columns))
	for i, column := range columns {
		row[i] = column.value(event)
	}
	s.rows = append(s.rows, row)
	if len(s.rows) < rebuildBatchRows {
		return nil
	}
	return s.flush(ctx, a)
}

func (s *stagedRows) flush(ctx context.Context, a *Analytics) error {
	if len(s.rows) == 0 {
		return nil
	}
	if err := a.execBatch(ctx, s.query, s.rows); err != nil {
		return err
	}
	s.sent += len(s.rows)
	s.rows = s.rows[:0]
	return nil
}

// ReplaceEventMonth makes every projected table hold exactly events for
// month: it fills each table's staging table with the rows of events, then
// swaps the month's partition in, which ClickHouse does atomically per table.
// A month with no rows in a table has its partition dropped. Running it again
// with the same events leaves the same rows. The caller is the only writer of
// the projection (the reconciler, under its lock).
func (a *Analytics) ReplaceEventMonth(ctx context.Context, month control.EventMonth, events iter.Seq2[control.ProjectedEvent, error]) error {
	ctx = clickhousego.Context(ctx, clickhousego.WithSettings(clickhousego.Settings{"async_insert": 0}))
	staged := make([]*stagedRows, len(projection))
	for i, table := range projection {
		if _, err := a.db.ExecContext(ctx, fmt.Sprintf(`CREATE OR REPLACE TABLE %s AS %s`, table.staging(), table.name)); err != nil {
			return err
		}
		names := make([]string, 0, len(table.allColumns()))
		for _, column := range table.allColumns() {
			names = append(names, column.name)
		}
		staged[i] = &stagedRows{table: table, query: fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s)`,
			table.staging(), strings.Join(names, ", "), placeholders(len(names)))}
	}
	for event, err := range events {
		if err != nil {
			return err
		}
		if event.OccurredAt.Month() != month {
			return fmt.Errorf("clickhouse: event at %s is not in month %s", event.OccurredAt, month)
		}
		for _, s := range staged {
			if s.table.holds(event) {
				if err := s.add(ctx, a, event); err != nil {
					return err
				}
			}
		}
	}
	for _, s := range staged {
		if err := s.flush(ctx, a); err != nil {
			return err
		}
	}
	partition := fmt.Sprint(month.Partition())
	for _, s := range staged {
		statement := fmt.Sprintf(`ALTER TABLE %s REPLACE PARTITION ID '%s' FROM %s`, s.table.name, partition, s.table.staging())
		if s.sent == 0 {
			statement = fmt.Sprintf(`ALTER TABLE %s DROP PARTITION ID '%s'`, s.table.name, partition)
		}
		if _, err := a.db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// projectionWhere always returns a WHERE clause over a projected table (so
// callers may append AND conditions): the scope, the application and
// environment filters, and the window, its bounds read as event times.
func projectionWhere(ctx context.Context, query control.ObservabilityQuery) (string, []any, error) {
	clauses, args := scopeClauses(ctx, query)
	from, err := control.EventBoundOf(query.From, "/from", false)
	if err != nil {
		return "", nil, err
	}
	to, err := control.EventBoundOf(query.To, "/to", true)
	if err != nil {
		return "", nil, err
	}
	if !from.IsZero() {
		clauses = append(clauses, "occurred_at >= ?")
		args = append(args, from.UnixMicro())
	}
	if !to.IsZero() {
		clauses = append(clauses, "occurred_at < ?")
		args = append(args, to.UnixMicro())
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, nil
}

// nullable is a measure as the driver writes a Nullable column: NULL when
// absent (a typed nil pointer would be written as zero).
func nullable[T any](measure *T) any {
	if measure == nil {
		return nil
	}
	return *measure
}

func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}
