package clickhouse

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	clickhousego "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
)

type Analytics struct {
	db          *sql.DB
	now         func() time.Time
	asyncInsert bool
}

func NewAnalytics(db *sql.DB, now func() time.Time) *Analytics {
	if now == nil {
		now = time.Now
	}
	return &Analytics{db: db, now: now}
}

// WithAsyncInsert toggles ClickHouse server-side async_insert coalescing on
// write paths (enabled via OHMYRASP_CLICKHOUSE_ASYNC_INSERT).
func (a *Analytics) WithAsyncInsert(enabled bool) *Analytics {
	a.asyncInsert = enabled
	return a
}

// writeContext states the insert settings every write runs with instead of
// inheriting the server's: async or not as configured, and in either case
// answered only once the rows are stored, so an acknowledged write is one the
// caller may record as done.
func (a *Analytics) writeContext(ctx context.Context) context.Context {
	async := 0
	if a.asyncInsert {
		async = 1
	}
	return clickhousego.Context(ctx, clickhousego.WithSettings(clickhousego.Settings{
		"async_insert":          async,
		"wait_for_async_insert": 1,
	}))
}

// Rows of the event tables are versioned: a tombstone outranks the data row
// of the same generation (ReplacingMergeTree(row_version, is_deleted)).
const (
	dataRowVersion      = 1
	tombstoneRowVersion = 2
)

// eventKeyColumns are what every event table is keyed and partitioned by,
// with the row's version and deletion mark. A tombstone sets only these.
const eventKeyColumns = "generation, row_version, is_deleted, id, application_id, environment_id, occurred_at"

// eventTable is an analytics table that projected events reach: which event
// types it holds and what a data row holds beyond the key.
type eventTable struct {
	name    string
	holds   func(eventType string) bool
	columns string
	values  func(event control.SecurityEvent, attributes string) []any
}

func eventsOfType(eventType string) func(string) bool {
	return func(t string) bool { return t == eventType }
}

var eventTables = []eventTable{
	{
		name:    "security_events",
		holds:   func(string) bool { return true },
		columns: "type, agent_id, policy_id, policy_version, hook, algorithm, algorithm_canonical, severity, message, attributes_json",
		values: func(e control.SecurityEvent, attributes string) []any {
			return []any{e.Type, e.AgentID, e.PolicyID, e.PolicyVersion, e.Hook, e.Algorithm, control.CanonicalAlgorithm(e.Algorithm), e.Severity, e.Message, attributes}
		},
	},
	{
		name:    "hook_events",
		holds:   eventsOfType("hook"),
		columns: "agent_id, policy_id, policy_version, hook, class_name, method_name, action, latency_us, attributes_json",
		values: func(e control.SecurityEvent, attributes string) []any {
			return []any{e.AgentID, e.PolicyID, e.PolicyVersion, e.Hook, attrString(e.Attributes, "class_name"), attrString(e.Attributes, "method_name"),
				attrString(e.Attributes, "action"), attrUInt64(e.Attributes, "latency_us"), attributes}
		},
	},
	{
		name:    "performance_events",
		holds:   eventsOfType("performance"),
		columns: "agent_id, policy_id, policy_version, cpu_overhead_pct, memory_overhead_bytes, hook_latency_p50_us, hook_latency_p95_us, rule_eval_p95_us, attributes_json",
		values: func(e control.SecurityEvent, attributes string) []any {
			return []any{e.AgentID, e.PolicyID, e.PolicyVersion, attrFloat64(e.Attributes, "cpu_overhead_pct"), attrInt64(e.Attributes, "memory_overhead_bytes"),
				attrUInt64(e.Attributes, "hook_latency_p50_us"), attrUInt64(e.Attributes, "hook_latency_p95_us"), attrUInt64(e.Attributes, "rule_eval_p95_us"), attributes}
		},
	},
	{
		name:    "crash_events",
		holds:   eventsOfType("crash"),
		columns: "agent_id, runtime, agent_version, error_class, message, stack_trace, attributes_json",
		values: func(e control.SecurityEvent, attributes string) []any {
			return []any{e.AgentID, attrString(e.Attributes, "runtime"), attrString(e.Attributes, "agent_version"), attrString(e.Attributes, "error_class"),
				e.Message, attrString(e.Attributes, "stack_trace"), attributes}
		},
	},
}

func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}

// ProjectEvents writes events into every event table that holds them, one
// prepared batch per table. A row is keyed by its generation, so writing an
// event again (a retry after a lost acknowledgement, or a delivery another
// replica took over) leaves one row, and a tombstone written for the
// generation hides it whenever it arrives.
func (a *Analytics) ProjectEvents(ctx context.Context, events []control.ProjectedEvent) error {
	if len(events) == 0 {
		return nil
	}
	ingestedAt := a.now().UTC()
	attributes := make([]string, len(events))
	for i, event := range events {
		encoded, err := marshalAttributes(event.Attributes)
		if err != nil {
			return err
		}
		attributes[i] = encoded
	}
	ctx = a.writeContext(ctx)
	for _, table := range eventTables {
		var rows [][]any
		for i, event := range events {
			if !table.holds(event.Type) {
				continue
			}
			e := event.SecurityEvent
			row := []any{event.Generation, dataRowVersion, 0, e.ID, e.ApplicationID, e.EnvironmentID, e.OccurredAt.UTC(), ingestedAt}
			rows = append(rows, append(row, table.values(e, attributes[i])...))
		}
		if len(rows) == 0 {
			continue
		}
		query := fmt.Sprintf(`INSERT INTO %s (%s, ingested_at, %s) VALUES (%s)`, table.name, eventKeyColumns, table.columns, placeholders(len(rows[0])))
		if err := a.execBatch(ctx, query, rows); err != nil {
			return err
		}
	}
	return nil
}

// RetractEvents withdraws generations of purged events from analytics: it
// writes a tombstone for each in every table that can hold it and returns once
// the server has stored them, then removes the data rows they mask so those
// are gone without FINAL too. A data row that arrives later stays hidden
// behind its tombstone and is dropped by the next merge. Retracting again
// changes nothing, and generations are never reused, so a retraction cannot
// reach a later copy of the same event id.
func (a *Analytics) RetractEvents(ctx context.Context, retractions []control.EventRetraction) error {
	if len(retractions) == 0 {
		return nil
	}
	writeCtx := a.writeContext(ctx)
	for _, table := range eventTables {
		var rows [][]any
		var generations []any
		for _, r := range retractions {
			if table.holds(r.Type) {
				rows = append(rows, []any{r.Generation, tombstoneRowVersion, 1, r.ID, r.ApplicationID, r.EnvironmentID, r.OccurredAt.UTC()})
				generations = append(generations, r.Generation)
			}
		}
		if len(rows) == 0 {
			continue
		}
		query := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s)`, table.name, eventKeyColumns, placeholders(len(rows[0])))
		if err := a.execBatch(writeCtx, query, rows); err != nil {
			return err
		}
		deleteCtx := clickhousego.Context(ctx, clickhousego.WithSettings(clickhousego.Settings{"lightweight_deletes_sync": 2}))
		if _, err := a.db.ExecContext(deleteCtx, fmt.Sprintf(`DELETE FROM %s WHERE generation IN (%s) AND is_deleted = 0`, table.name, placeholders(len(generations))), generations...); err != nil {
			return err
		}
	}
	return nil
}

func (a *Analytics) execBatch(ctx context.Context, query string, rows [][]any) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, row := range rows {
		if _, err := stmt.ExecContext(ctx, row...); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			return err
		}
	}
	if err := stmt.Close(); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (a *Analytics) IngestDependency(ctx context.Context, dep control.Dependency, environmentID string) error {
	dep = control.NormalizeDependency(dep)
	if dep.ID == "" {
		dep.ID = control.NewID("dep")
	}
	if dep.ObservedAt.IsZero() {
		dep.ObservedAt = a.now().UTC()
	}
	licenses := dep.Licenses
	if licenses == nil {
		licenses = []string{}
	}
	vulnerabilities := dep.Vulnerabilities
	if vulnerabilities == nil {
		vulnerabilities = []control.DependencyVulnerability{}
	}
	vulnerabilitiesJSON, err := json.Marshal(vulnerabilities)
	if err != nil {
		return err
	}
	_, err = a.db.ExecContext(a.writeContext(ctx), `
		INSERT INTO dependency_observations (
			id, application_id, environment_id, agent_id, name, version, ecosystem,
			package_path, licenses, vulnerabilities_json, observed_at, ingested_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, dep.ID, dep.ApplicationID, environmentID, dep.AgentID, dep.Name, dep.Version, dep.Ecosystem, dep.PackagePath, licenses, string(vulnerabilitiesJSON), dep.ObservedAt.UTC(), a.now().UTC())
	return err
}

func (a *Analytics) EventOverview(ctx context.Context) (control.EventOverview, error) {
	overview := control.EventOverview{
		EventsByType:     map[string]int{},
		EventsBySeverity: map[string]int{},
	}
	if err := a.db.QueryRowContext(ctx, `SELECT count() FROM security_events FINAL`).Scan(&overview.EventCount); err != nil {
		return control.EventOverview{}, err
	}
	if err := scanCounts(ctx, a.db, `SELECT type, count() FROM security_events FINAL GROUP BY type`, overview.EventsByType); err != nil {
		return control.EventOverview{}, err
	}
	if err := scanCounts(ctx, a.db, `SELECT severity, count() FROM security_events FINAL GROUP BY severity`, overview.EventsBySeverity); err != nil {
		return control.EventOverview{}, err
	}
	return overview, nil
}

// EventTombstoneRetention is how long a tombstone keeps hiding its
// generation before maintenance may sweep it. A tombstone is what hides a
// delivery that lands after its event was retracted, so it must outlive every
// write of that generation still on its way: a delivery holds its claim for a
// lease of a minute, and ClickHouse answers an insert within seconds, or
// after async_insert_busy_timeout_ms when it coalesces. Seven days covers
// those many times over. The residual is a writer stalled longer than this
// between reading an event and its insert landing (a process paused for a
// week): its row would be visible again, and nothing in Postgres repairs it.
const EventTombstoneRetention = 7 * 24 * time.Hour

// sweepRetractedGenerations removes the rows of every generation in table
// whose tombstone is older than EventTombstoneRetention, within the cleanup's
// cutoff and scope: the tombstone and any data row that arrived after the
// retraction and has not merged with it yet, which would otherwise be visible
// once its tombstone is gone. Event rows leave analytics only this way and
// through retractions; nothing deletes them by date, which would remove
// tombstones that still guard late deliveries and newer generations that
// replay an old event.
func (a *Analytics) sweepRetractedGenerations(ctx context.Context, table string, request control.MaintenanceCleanupRequest) error {
	where, args := clickHouseCleanupWhere("occurred_at", request)
	args = append(args, int64(EventTombstoneRetention/time.Second))
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(
		`ALTER TABLE %[1]s DELETE WHERE generation IN (SELECT generation FROM %[1]s %[2]s AND is_deleted = 1 AND ingested_at < now64(3) - toIntervalSecond(?))`,
		table, where), args...)
	return err
}

func (a *Analytics) CleanupOperationalData(ctx context.Context, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupReport, error) {
	request, err := control.NormalizeMaintenanceCleanupRequest(request)
	if err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	report := control.MaintenanceCleanupReport{
		ApplicationID: request.ApplicationID,
		Before:        request.Before,
		DryRun:        request.DryRun,
		Counts: map[string]int{
			"clickhouse_events":        0,
			"clickhouse_event_details": 0,
			"clickhouse_dependencies":  0,
			"clickhouse_rollups":       0,
		},
	}
	if request.IncludeEvents {
		events, err := a.countCleanupRows(ctx, "security_events", "occurred_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["clickhouse_events"] = events
		for _, table := range []string{"hook_events", "performance_events", "crash_events"} {
			count, err := a.countCleanupRows(ctx, table, "occurred_at", request)
			if err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
			report.Counts["clickhouse_event_details"] += count
		}
		for _, table := range []string{"rule_overhead_rollups_v2", "rule_overhead_rollups"} {
			rollups, err := a.countCleanupRows(ctx, table, "bucket_start", request)
			if err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
			report.Counts["clickhouse_rollups"] += rollups
		}
		if !request.DryRun {
			for _, table := range eventTables {
				if err := a.sweepRetractedGenerations(ctx, table.name, request); err != nil {
					return control.MaintenanceCleanupReport{}, err
				}
			}
			for _, table := range []string{"rule_overhead_rollups_v2", "rule_overhead_rollups"} {
				if err := a.deleteCleanupRows(ctx, table, "bucket_start", request); err != nil {
					return control.MaintenanceCleanupReport{}, err
				}
			}
		}
	}
	if request.IncludeDependencies {
		count, err := a.countCleanupRows(ctx, "dependency_observations", "observed_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["clickhouse_dependencies"] = count
		if !request.DryRun {
			if err := a.deleteCleanupRows(ctx, "dependency_observations", "observed_at", request); err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
		}
	}
	return report, nil
}

func (a *Analytics) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	ruleOverhead, err := a.ruleOverhead(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	hookLatency, err := a.hookLatency(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	agentOverhead, err := a.agentOverhead(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	maxAgentCPU, err := a.maxAgentCPUOverhead(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	policyPerformance, err := a.policyPerformance(ctx, query)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	return control.ObservabilityReport{
		RuleOverhead:           ruleOverhead,
		HookLatency:            hookLatency,
		AgentOverhead:          agentOverhead,
		PolicyPerformance:      policyPerformance,
		MaxAgentCPUOverheadPCT: maxAgentCPU,
	}, nil
}

func (a *Analytics) RuleOverhead(ctx context.Context, applicationID string, policyID string) ([]RuleOverhead, error) {
	innerWhere := `WHERE application_id = ?`
	args := []any{applicationID}
	if policyID != "" {
		innerWhere += ` AND policy_id = ?`
		args = append(args, policyID)
	}
	query := `
		SELECT policy_id, policy_version, rule_id, hook,
			total_executions,
			total_blocked,
			if(total_executions > 0, toFloat64(sum_total_ns) / toFloat64(total_executions) / 1000.0, 0.0) AS avg_latency_us,
			toUInt64(0) AS p95_latency_us,
			toUInt64(max_rule_ns / 1000.0) AS max_latency_us
		FROM (
			SELECT policy_id, policy_version, rule_id, hook,
				sum(executions) AS total_executions,
				sum(blocked) AS total_blocked,
				sum(total_ns) AS sum_total_ns,
				max(max_ns) AS max_rule_ns
			FROM rule_overhead_rollups_v2
			` + innerWhere + `
			GROUP BY policy_id, policy_version, rule_id, hook
		)
		ORDER BY avg_latency_us DESC, max_latency_us DESC
		LIMIT 100
	`
	rows, err := a.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var overhead []RuleOverhead
	for rows.Next() {
		var item RuleOverhead
		if err := rows.Scan(&item.PolicyID, &item.PolicyVersion, &item.RuleID, &item.Hook, &item.Executions, &item.Blocked, &item.AverageLatencyUS, &item.P95LatencyUS, &item.MaxLatencyUS); err != nil {
			return nil, err
		}
		overhead = append(overhead, item)
	}
	return overhead, rows.Err()
}

func (a *Analytics) ruleOverhead(ctx context.Context, query control.ObservabilityQuery) ([]control.RuleOverhead, error) {
	where, args := observabilityWhere(query)
	sqlText := `
		SELECT policy_id, policy_version, rule_id, hook,
			total_executions,
			total_blocked,
			if(total_executions > 0, toFloat64(sum_total_ns) / toFloat64(total_executions) / 1000.0, 0.0) AS avg_latency_us,
			toUInt64(0) AS p95_latency_us,
			toUInt64(max_rule_ns / 1000.0) AS max_latency_us
		FROM (
			SELECT policy_id, policy_version, rule_id, hook,
				sum(executions) AS total_executions,
				sum(blocked) AS total_blocked,
				sum(total_ns) AS sum_total_ns,
				max(max_ns) AS max_rule_ns
			FROM rule_overhead_rollups_v2` + where + `
			GROUP BY policy_id, policy_version, rule_id, hook
		)
		ORDER BY avg_latency_us DESC, max_latency_us DESC
		LIMIT 100
	`
	rows, err := a.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.RuleOverhead
	for rows.Next() {
		var item control.RuleOverhead
		var policyVersion uint32
		var executions uint64
		var blocked uint64
		var p95LatencyUS uint64
		var maxLatencyUS uint64
		if err := rows.Scan(&item.PolicyID, &policyVersion, &item.RuleID, &item.Hook, &executions, &blocked, &item.AverageLatencyUS, &p95LatencyUS, &maxLatencyUS); err != nil {
			return nil, err
		}
		item.PolicyVersion = int(policyVersion)
		item.Executions = intFromUint64(executions)
		item.Blocked = intFromUint64(blocked)
		item.P95LatencyUS = intFromUint64(p95LatencyUS)
		item.MaxLatencyUS = intFromUint64(maxLatencyUS)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *Analytics) hookLatency(ctx context.Context, query control.ObservabilityQuery) ([]control.HookLatency, error) {
	sqlText := `
		SELECT hook, count(), avg(latency_us), toUInt64(quantile(0.50)(latency_us)), toUInt64(quantile(0.95)(latency_us)), max(latency_us)
		FROM hook_events FINAL
	`
	where, args := observabilityWhere(query)
	sqlText += where
	sqlText += ` GROUP BY hook ORDER BY 5 DESC LIMIT 100`
	rows, err := a.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.HookLatency
	for rows.Next() {
		var item control.HookLatency
		var calls uint64
		var p50LatencyUS uint64
		var p95LatencyUS uint64
		var maxLatencyUS uint64
		if err := rows.Scan(&item.Hook, &calls, &item.AverageLatencyUS, &p50LatencyUS, &p95LatencyUS, &maxLatencyUS); err != nil {
			return nil, err
		}
		item.Calls = intFromUint64(calls)
		item.P50LatencyUS = intFromUint64(p50LatencyUS)
		item.P95LatencyUS = intFromUint64(p95LatencyUS)
		item.MaxLatencyUS = intFromUint64(maxLatencyUS)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *Analytics) agentOverhead(ctx context.Context, query control.ObservabilityQuery) ([]control.AgentOverhead, error) {
	sqlText := `
		SELECT agent_id, count(), avg(cpu_overhead_pct), toInt64(avg(memory_overhead_bytes)),
			max(hook_latency_p95_us), max(rule_eval_p95_us)
		FROM performance_events FINAL
	`
	where, args := observabilityWhere(query)
	sqlText += where
	sqlText += ` GROUP BY agent_id ORDER BY 5 DESC LIMIT 100`
	rows, err := a.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.AgentOverhead
	for rows.Next() {
		var item control.AgentOverhead
		var samples uint64
		var hookLatencyP95US uint64
		var ruleEvalP95US uint64
		if err := rows.Scan(&item.AgentID, &samples, &item.CPUOverheadPCT, &item.MemoryOverheadBytes, &hookLatencyP95US, &ruleEvalP95US); err != nil {
			return nil, err
		}
		item.Samples = intFromUint64(samples)
		item.HookLatencyP95US = intFromUint64(hookLatencyP95US)
		item.RuleEvalP95US = intFromUint64(ruleEvalP95US)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *Analytics) maxAgentCPUOverhead(ctx context.Context, query control.ObservabilityQuery) (*float64, error) {
	where, args := observabilityWhere(query)
	sqlText := `
		SELECT count(), max(agent_avg_cpu)
		FROM (
			SELECT avg(cpu_overhead_pct) AS agent_avg_cpu
			FROM performance_events FINAL` + where + `
			GROUP BY agent_id
		)
	`
	var agentCount uint64
	var maxCPU float64
	if err := a.db.QueryRowContext(ctx, sqlText, args...).Scan(&agentCount, &maxCPU); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	if agentCount == 0 {
		return nil, nil
	}
	return &maxCPU, nil
}

func (a *Analytics) policyPerformance(ctx context.Context, query control.ObservabilityQuery) ([]control.PolicyPerformance, error) {
	sqlText := `
		SELECT policy_id, policy_version, count(), avg(cpu_overhead_pct),
			max(hook_latency_p95_us), max(rule_eval_p95_us)
		FROM performance_events FINAL
	`
	where, args := observabilityWhere(query)
	sqlText += where
	sqlText += ` GROUP BY policy_id, policy_version ORDER BY 5 DESC LIMIT 100`
	rows, err := a.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.PolicyPerformance
	for rows.Next() {
		var item control.PolicyPerformance
		var policyVersion uint32
		var samples uint64
		var hookLatencyP95US uint64
		var ruleEvalP95US uint64
		if err := rows.Scan(&item.PolicyID, &policyVersion, &samples, &item.CPUOverheadPCT, &hookLatencyP95US, &ruleEvalP95US); err != nil {
			return nil, err
		}
		item.PolicyVersion = int(policyVersion)
		item.Samples = intFromUint64(samples)
		item.HookLatencyP95US = intFromUint64(hookLatencyP95US)
		item.RuleEvalP95US = intFromUint64(ruleEvalP95US)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *Analytics) RecordRuleOverhead(ctx context.Context, sample RuleOverheadSample) error {
	totalNS := sample.TotalNS
	if totalNS == 0 && sample.AverageLatencyUS > 0 && sample.Executions > 0 {
		totalNS = uint64(sample.AverageLatencyUS * 1000.0 * float64(sample.Executions))
	}
	maxNS := sample.MaxNS
	if maxNS == 0 && sample.MaxLatencyUS > 0 {
		maxNS = sample.MaxLatencyUS * 1000
	}
	return a.RecordRuleOverheads(ctx, []control.RuleOverheadSample{{
		BucketStart:   sample.BucketStart,
		ApplicationID: sample.ApplicationID,
		EnvironmentID: sample.EnvironmentID,
		PolicyID:      sample.PolicyID,
		PolicyVersion: sample.PolicyVersion,
		RuleID:        sample.RuleID,
		Hook:          sample.Hook,
		Executions:    sample.Executions,
		Blocked:       sample.Blocked,
		TotalNS:       totalNS,
		MaxNS:         maxNS,
	}})
}

func (a *Analytics) RecordRuleOverheads(ctx context.Context, samples []control.RuleOverheadSample) error {
	if len(samples) == 0 {
		return nil
	}
	defaultBucket := a.now().UTC().Truncate(time.Minute)
	rows := make([][]any, len(samples))
	for i, s := range samples {
		bucket := s.BucketStart
		if bucket.IsZero() {
			bucket = defaultBucket
		}
		rows[i] = []any{bucket.UTC(), s.ApplicationID, s.EnvironmentID, s.PolicyID, s.PolicyVersion, s.RuleID, s.Hook, s.Executions, s.Blocked, s.TotalNS, s.MaxNS}
	}
	return a.execBatch(a.writeContext(ctx), `
		INSERT INTO rule_overhead_rollups_v2 (
			bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook,
			executions, blocked, total_ns, max_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rows)
}

func marshalAttributes(attributes map[string]any) (string, error) {
	if attributes == nil {
		return "{}", nil
	}
	body, err := json.Marshal(attributes)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func attrString(attributes map[string]any, key string) string {
	value, ok := attributes[key]
	if !ok || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		return fmt.Sprint(value)
	}
}

func attrUInt64(attributes map[string]any, key string) uint64 {
	value, ok := attributes[key]
	if !ok || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case uint64:
		return typed
	case uint:
		return uint64(typed)
	case int:
		if typed < 0 {
			return 0
		}
		return uint64(typed)
	case int64:
		if typed < 0 {
			return 0
		}
		return uint64(typed)
	case float64:
		if typed < 0 {
			return 0
		}
		return uint64(typed)
	case json.Number:
		parsed, _ := strconv.ParseUint(string(typed), 10, 64)
		return parsed
	case string:
		parsed, _ := strconv.ParseUint(typed, 10, 64)
		return parsed
	default:
		return 0
	}
}

func attrInt64(attributes map[string]any, key string) int64 {
	value, ok := attributes[key]
	if !ok || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case json.Number:
		parsed, _ := strconv.ParseInt(string(typed), 10, 64)
		return parsed
	case string:
		parsed, _ := strconv.ParseInt(typed, 10, 64)
		return parsed
	default:
		return 0
	}
}

func attrFloat64(attributes map[string]any, key string) float64 {
	value, ok := attributes[key]
	if !ok || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case float64:
		return typed
	case float32:
		return float64(typed)
	case int:
		return float64(typed)
	case int64:
		return float64(typed)
	case json.Number:
		parsed, _ := strconv.ParseFloat(string(typed), 64)
		return parsed
	case string:
		parsed, _ := strconv.ParseFloat(typed, 64)
		return parsed
	default:
		return 0
	}
}

func scanCounts(ctx context.Context, db *sql.DB, query string, target map[string]int) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var count uint64
		if err := rows.Scan(&key, &count); err != nil {
			return err
		}
		target[key] = int(count)
	}
	return rows.Err()
}

func observabilityWhere(query control.ObservabilityQuery) (string, []any) {
	clauses, args := query.Scope.ClickHouse("application_id", nil, nil)
	if query.ApplicationID != "" {
		clauses = append(clauses, "application_id = ?")
		args = append(args, query.ApplicationID)
	}
	if query.PolicyID != "" {
		clauses = append(clauses, "policy_id = ?")
		args = append(args, query.PolicyID)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func (a *Analytics) countCleanupRows(ctx context.Context, table string, timeColumn string, request control.MaintenanceCleanupRequest) (int, error) {
	where, args := clickHouseCleanupWhere(timeColumn, request)
	var count uint64
	if err := a.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT count() FROM %s %s`, readableTable(table), where), args...).Scan(&count); err != nil {
		return 0, err
	}
	return intFromUint64(count), nil
}

func (a *Analytics) deleteCleanupRows(ctx context.Context, table string, timeColumn string, request control.MaintenanceCleanupRequest) error {
	where, args := clickHouseCleanupWhere(timeColumn, request)
	_, err := a.db.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s DELETE %s`, table, where), args...)
	return err
}

func clickHouseCleanupWhere(timeColumn string, request control.MaintenanceCleanupRequest) (string, []any) {
	args := []any{request.Before}
	clauses := []string{fmt.Sprintf("%s < ?", timeColumn)}
	if request.ApplicationID != "" {
		clauses = append(clauses, "application_id = ?")
		args = append(args, request.ApplicationID)
	}
	return "WHERE " + strings.Join(clauses, " AND "), args
}

// readableTable is how a read names table: event tables through FINAL, which
// collapses each generation to its newest row and leaves out tombstones.
func readableTable(table string) string {
	for _, events := range eventTables {
		if events.name == table {
			return table + " FINAL"
		}
	}
	return table
}

func intFromUint64(value uint64) int {
	maxInt := uint64(^uint(0) >> 1)
	if value > maxInt {
		return int(maxInt)
	}
	return int(value)
}

type RuleOverhead struct {
	PolicyID         string  `json:"policy_id"`
	PolicyVersion    uint32  `json:"policy_version"`
	RuleID           string  `json:"rule_id"`
	Hook             string  `json:"hook"`
	Executions       uint64  `json:"executions"`
	Blocked          uint64  `json:"blocked"`
	AverageLatencyUS float64 `json:"average_latency_us"`
	P95LatencyUS     uint64  `json:"p95_latency_us"`
	MaxLatencyUS     uint64  `json:"max_latency_us"`
}

type RuleOverheadSample struct {
	BucketStart      time.Time
	ApplicationID    string
	EnvironmentID    string
	PolicyID         string
	PolicyVersion    uint32
	RuleID           string
	Hook             string
	Executions       uint64
	Blocked          uint64
	TotalNS          uint64
	MaxNS            uint64
	AverageLatencyUS float64
	P95LatencyUS     uint64
	MaxLatencyUS     uint64
}
