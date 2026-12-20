package clickhouse

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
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

// CleanupOperationalData deletes what analytics holds that has no record
// elsewhere: rule overhead rollups and dependency observations. Events are a
// projection of Postgres, so they leave analytics when the reconciler
// rebuilds the months Postgres cleanup changed.
func (a *Analytics) CleanupOperationalData(ctx context.Context, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupReport, error) {
	request, err := control.NormalizeMaintenanceCleanupRequest(request)
	if err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	report := control.MaintenanceCleanupReport{
		ApplicationID: request.ApplicationID,
		Before:        request.Before,
		DryRun:        request.DryRun,
		Counts:        map[string]int{"clickhouse_dependencies": 0, "clickhouse_rollups": 0},
	}
	tables := []struct {
		name, timeColumn, count string
		included                bool
	}{
		{"rule_overhead_rollups_v2", "bucket_start", "clickhouse_rollups", request.IncludeEvents},
		{"rule_overhead_rollups", "bucket_start", "clickhouse_rollups", request.IncludeEvents},
		{"dependency_observations", "observed_at", "clickhouse_dependencies", request.IncludeDependencies},
	}
	for _, table := range tables {
		if !table.included {
			continue
		}
		count, err := a.countCleanupRows(ctx, table.name, table.timeColumn, request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts[table.count] += count
		if !request.DryRun {
			if err := a.deleteCleanupRows(ctx, table.name, table.timeColumn, request); err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
		}
	}
	return report, nil
}

// Observability reads each dataset on its own. A dataset whose read fails is
// reported unavailable (and logged) while the others still answer; only a
// cancelled request fails as a whole.
func (a *Analytics) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	report := control.ObservabilityReport{
		RuleOverhead:      readDataset(ctx, "rule_overhead", func() ([]control.RuleOverhead, error) { return a.ruleOverhead(ctx, query) }),
		DetectionLatency:  readDataset(ctx, "detection_latency", func() ([]control.HookLatency, error) { return a.detectionLatency(ctx, query) }),
		AgentOverhead:     readDataset(ctx, "agent_overhead", func() ([]control.AgentOverhead, error) { return a.agentOverhead(ctx, query) }),
		PolicyPerformance: readDataset(ctx, "policy_performance", func() ([]control.PolicyPerformance, error) { return a.policyPerformance(ctx, query) }),
	}
	if report.AgentOverhead.Available {
		maxAgentCPU, err := a.maxAgentCPUOverhead(ctx, query)
		if err != nil {
			slog.WarnContext(ctx, "analytics: max agent cpu overhead unavailable", "error", err)
		}
		report.MaxAgentCPUOverheadPCT = maxAgentCPU
	}
	return report, ctx.Err()
}

func readDataset[T any](ctx context.Context, name string, read func() ([]T, error)) control.Dataset[T] {
	items, err := read()
	if err != nil {
		slog.WarnContext(ctx, "analytics: observability dataset unavailable", "dataset", name, "error", err)
		return control.Dataset[T]{Items: []T{}}
	}
	if items == nil {
		items = []T{}
	}
	return control.Dataset[T]{Available: true, Items: items}
}

// observabilityRows is how many rows each dataset returns, most costly first.
const observabilityRows = 100

// ruleOverhead sums the rollups of the window per algorithm (the daemon sends
// the algorithm as rule_id), hook and, when a producer attributes samples, policy.
func (a *Analytics) ruleOverhead(ctx context.Context, query control.ObservabilityQuery) ([]control.RuleOverhead, error) {
	where, args := observabilityWhere(query, "bucket_start")
	rows, err := a.db.QueryContext(ctx, `
		SELECT policy_id, policy_version, rule_id, hook,
			total_executions,
			total_blocked,
			if(total_executions > 0, toFloat64(sum_total_ns) / toFloat64(total_executions) / 1000.0, 0.0) AS avg_latency_us,
			toUInt64(max_rule_ns / 1000.0) AS max_latency_us
		FROM (
			SELECT policy_id, policy_version, rule_id, hook,
				sum(executions) AS total_executions,
				sum(blocked) AS total_blocked,
				sum(total_ns) AS sum_total_ns,
				max(max_ns) AS max_rule_ns
			FROM rule_overhead_rollups_v2`+where+`
			GROUP BY policy_id, policy_version, rule_id, hook
		)
		ORDER BY avg_latency_us DESC, max_latency_us DESC, rule_id ASC, hook ASC, policy_id ASC, policy_version ASC
		LIMIT `+strconv.Itoa(observabilityRows), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.RuleOverhead
	for rows.Next() {
		var item control.RuleOverhead
		var policyVersion uint32
		var executions, blocked, maxLatencyUS uint64
		if err := rows.Scan(&item.PolicyID, &policyVersion, &item.Algorithm, &item.Hook, &executions, &blocked, &item.AverageLatencyUS, &maxLatencyUS); err != nil {
			return nil, err
		}
		item.PolicyVersion = int(policyVersion)
		item.Executions = intFromUint64(executions)
		item.Blocked = intFromUint64(blocked)
		item.MaxLatencyUS = intFromUint64(maxLatencyUS)
		items = append(items, item)
	}
	return items, rows.Err()
}

// detectionLatency covers every event that reported a latency, whatever its
// type: the shipped daemon reports it on attack events.
func (a *Analytics) detectionLatency(ctx context.Context, query control.ObservabilityQuery) ([]control.HookLatency, error) {
	where, args, err := projectionWhere(query)
	if err != nil {
		return nil, err
	}
	rows, err := a.db.QueryContext(ctx, `
		SELECT hook, count(), avg(latency), toUInt64(quantile(0.50)(latency)), toUInt64(quantile(0.95)(latency)), max(latency)
		FROM (
			SELECT hook, assumeNotNull(latency_us) AS latency
			FROM security_events`+where+` AND latency_us IS NOT NULL
		)
		GROUP BY hook ORDER BY 5 DESC, hook ASC LIMIT `+strconv.Itoa(observabilityRows), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.HookLatency
	for rows.Next() {
		var item control.HookLatency
		var samples, p50, p95, maxLatency uint64
		if err := rows.Scan(&item.Hook, &samples, &item.AverageLatencyUS, &p50, &p95, &maxLatency); err != nil {
			return nil, err
		}
		item.Samples = intFromUint64(samples)
		item.P50LatencyUS = intFromUint64(p50)
		item.P95LatencyUS = intFromUint64(p95)
		item.MaxLatencyUS = intFromUint64(maxLatency)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *Analytics) agentOverhead(ctx context.Context, query control.ObservabilityQuery) ([]control.AgentOverhead, error) {
	where, args, err := projectionWhere(query)
	if err != nil {
		return nil, err
	}
	rows, err := a.db.QueryContext(ctx, `
		SELECT agent_id, count(), ifNull(avg(cpu_overhead_pct), 0), toInt64(ifNull(avg(memory_overhead_bytes), 0)),
			ifNull(max(hook_latency_p95_us), 0), ifNull(max(rule_eval_p95_us), 0)
		FROM performance_events`+where+` AND agent_id != ''
		GROUP BY agent_id ORDER BY 5 DESC, agent_id ASC LIMIT `+strconv.Itoa(observabilityRows), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.AgentOverhead
	for rows.Next() {
		var item control.AgentOverhead
		var samples, hookLatencyP95US, ruleEvalP95US uint64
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
	where, args, err := projectionWhere(query)
	if err != nil {
		return nil, err
	}
	var agentCount uint64
	var maxCPU float64
	if err = a.db.QueryRowContext(ctx, `
		SELECT count(), ifNull(max(agent_avg_cpu), 0)
		FROM (
			SELECT avg(cpu_overhead_pct) AS agent_avg_cpu
			FROM performance_events`+where+` AND agent_id != ''
			GROUP BY agent_id
		)`, args...).Scan(&agentCount, &maxCPU); err != nil {
		return nil, err
	}
	if agentCount == 0 {
		return nil, nil
	}
	return &maxCPU, nil
}

func (a *Analytics) policyPerformance(ctx context.Context, query control.ObservabilityQuery) ([]control.PolicyPerformance, error) {
	where, args, err := projectionWhere(query)
	if err != nil {
		return nil, err
	}
	rows, err := a.db.QueryContext(ctx, `
		SELECT policy_id, policy_version, count(), ifNull(avg(cpu_overhead_pct), 0),
			ifNull(max(hook_latency_p95_us), 0), ifNull(max(rule_eval_p95_us), 0)
		FROM performance_events`+where+` AND policy_id != ''
		GROUP BY policy_id, policy_version ORDER BY 5 DESC, policy_id ASC, policy_version ASC LIMIT `+strconv.Itoa(observabilityRows), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []control.PolicyPerformance
	for rows.Next() {
		var item control.PolicyPerformance
		var policyVersion uint32
		var samples, hookLatencyP95US, ruleEvalP95US uint64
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
		rows[i] = []any{wholeMilliseconds(bucket), s.ApplicationID, s.EnvironmentID, s.PolicyID, s.PolicyVersion, s.RuleID, s.Hook, s.Executions, s.Blocked, s.TotalNS, s.MaxNS}
	}
	return a.execBatch(a.writeContext(ctx), `
		INSERT INTO rule_overhead_rollups_v2 (
			bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook,
			executions, blocked, total_ns, max_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rows)
}

// observabilityWhere always returns a WHERE clause (so callers may append AND
// conditions): the scope, the application and environment filters, and the
// window on timeColumn. An unset end of the range stays open. The driver binds
// a time.Time at second precision, so the bounds travel as milliseconds, which
// is the precision the tables hold, and each bound is rounded up to the next
// millisecond: a stored time is a whole millisecond, and it is inside [from, to)
// exactly when from <= it < to.
func observabilityWhere(query control.ObservabilityQuery, timeColumn string) (string, []any) {
	clauses, args := scopeClauses(query)
	if !query.From.IsZero() {
		clauses = append(clauses, timeColumn+" >= fromUnixTimestamp64Milli(?)")
		args = append(args, ceilUnixMilli(query.From))
	}
	if !query.To.IsZero() {
		clauses = append(clauses, timeColumn+" < fromUnixTimestamp64Milli(?)")
		args = append(args, ceilUnixMilli(query.To))
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// scopeClauses are the conditions of the caller's scope and the application
// and environment the query names.
func scopeClauses(query control.ObservabilityQuery) ([]string, []any) {
	clauses, args := query.Scope.ClickHouse("application_id", []string{"1"}, nil)
	if query.ApplicationID != "" {
		clauses = append(clauses, "application_id = ?")
		args = append(args, query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		clauses = append(clauses, "environment_id = ?")
		args = append(args, query.EnvironmentID)
	}
	return clauses, args
}

// wholeMilliseconds rounds t down to a millisecond, the precision of the
// tables. The driver writes a DateTime64(3) by dividing UnixNano, which rounds
// toward zero, so a time before the epoch would otherwise be stored in the
// millisecond after it.
func wholeMilliseconds(t time.Time) time.Time {
	return t.UTC().Truncate(time.Millisecond)
}

// ceilUnixMilli is t in Unix milliseconds, rounded up.
func ceilUnixMilli(t time.Time) int64 {
	millis := t.UnixMilli()
	if t.Nanosecond()%int(time.Millisecond) != 0 {
		millis++
	}
	return millis
}

func (a *Analytics) countCleanupRows(ctx context.Context, table string, timeColumn string, request control.MaintenanceCleanupRequest) (int, error) {
	where, args := clickHouseCleanupWhere(timeColumn, request)
	var count uint64
	if err := a.db.QueryRowContext(ctx, fmt.Sprintf(`SELECT count() FROM %s %s`, table, where), args...).Scan(&count); err != nil {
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

func intFromUint64(value uint64) int {
	maxInt := uint64(^uint(0) >> 1)
	if value > maxInt {
		return int(maxInt)
	}
	return int(value)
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
