package clickhouse

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	clickhousego "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
)

const maxTrackedSecondaryWrites = 10000

type Analytics struct {
	db               *sql.DB
	now              func() time.Time
	asyncInsert      bool
	secondaryMu      sync.Mutex
	writtenSecondary map[string]struct{}
}

func NewAnalytics(db *sql.DB, now func() time.Time) *Analytics {
	if now == nil {
		now = time.Now
	}
	return &Analytics{
		db:               db,
		now:              now,
		writtenSecondary: map[string]struct{}{},
	}
}

// WithAsyncInsert toggles ClickHouse server-side async_insert coalescing on
// write paths (enabled via OHMYRASP_CLICKHOUSE_ASYNC_INSERT).
func (a *Analytics) WithAsyncInsert(enabled bool) *Analytics {
	a.asyncInsert = enabled
	return a
}

func (a *Analytics) insertContext(ctx context.Context) context.Context {
	if !a.asyncInsert {
		return ctx
	}
	return clickhousego.Context(ctx, clickhousego.WithAsync(true))
}

func (a *Analytics) IngestEvent(ctx context.Context, event control.SecurityEvent) error {
	return a.IngestEvents(ctx, []control.SecurityEvent{event})
}

type preparedEvent struct {
	event      control.SecurityEvent
	attributes string
}

// IngestEvents writes a slice of security events into ClickHouse using a
// prepared batch per target table (mapped to PrepareBatch by clickhouse-go/v2),
// avoiding single-row INSERT part amplification.
func (a *Analytics) IngestEvents(ctx context.Context, events []control.SecurityEvent) error {
	if len(events) == 0 {
		return nil
	}
	ingestedAt := a.now().UTC()
	insertCtx := a.insertContext(ctx)
	prepared := make([]preparedEvent, 0, len(events))
	var hookEvents, perfEvents, crashEvents []preparedEvent
	for _, event := range events {
		if event.ID == "" {
			event.ID = control.NewID("evt")
		}
		if event.OccurredAt.IsZero() {
			event.OccurredAt = ingestedAt
		}
		attributes, err := marshalAttributes(event.Attributes)
		if err != nil {
			return err
		}
		item := preparedEvent{event: event, attributes: attributes}
		prepared = append(prepared, item)
		switch event.Type {
		case "hook":
			hookEvents = append(hookEvents, item)
		case "performance":
			perfEvents = append(perfEvents, item)
		case "crash":
			crashEvents = append(crashEvents, item)
		}
	}

	// Insert secondary detail tables BEFORE security_events so any failure in a
	// detail table never leaves duplicate rows in security_events on retry. Track
	// completed secondary IDs across partial retries and clear them once the
	// primary security_events batch commits.
	pendingHooks := a.filterPendingSecondary("hook_events", hookEvents)
	if len(pendingHooks) > 0 {
		if err := a.execBatch(insertCtx, `
			INSERT INTO hook_events (
				id, application_id, environment_id, agent_id, policy_id, policy_version,
				hook, class_name, method_name, action, latency_us, attributes_json, occurred_at, ingested_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, len(pendingHooks), func(stmt *sql.Stmt, idx int) error {
			item := pendingHooks[idx]
			e := item.event
			_, err := stmt.ExecContext(insertCtx,
				e.ID, e.ApplicationID, e.EnvironmentID, e.AgentID, e.PolicyID, e.PolicyVersion,
				e.Hook, attrString(e.Attributes, "class_name"), attrString(e.Attributes, "method_name"),
				attrString(e.Attributes, "action"), attrUInt64(e.Attributes, "latency_us"),
				item.attributes, e.OccurredAt.UTC(), ingestedAt,
			)
			return err
		}); err != nil {
			return err
		}
		a.markSecondaryWritten("hook_events", pendingHooks)
	}

	pendingPerfs := a.filterPendingSecondary("performance_events", perfEvents)
	if len(pendingPerfs) > 0 {
		if err := a.execBatch(insertCtx, `
			INSERT INTO performance_events (
				id, application_id, environment_id, agent_id, policy_id, policy_version,
				cpu_overhead_pct, memory_overhead_bytes, hook_latency_p50_us, hook_latency_p95_us,
				rule_eval_p95_us, attributes_json, occurred_at, ingested_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, len(pendingPerfs), func(stmt *sql.Stmt, idx int) error {
			item := pendingPerfs[idx]
			e := item.event
			_, err := stmt.ExecContext(insertCtx,
				e.ID, e.ApplicationID, e.EnvironmentID, e.AgentID, e.PolicyID, e.PolicyVersion,
				attrFloat64(e.Attributes, "cpu_overhead_pct"), attrInt64(e.Attributes, "memory_overhead_bytes"),
				attrUInt64(e.Attributes, "hook_latency_p50_us"), attrUInt64(e.Attributes, "hook_latency_p95_us"),
				attrUInt64(e.Attributes, "rule_eval_p95_us"), item.attributes, e.OccurredAt.UTC(), ingestedAt,
			)
			return err
		}); err != nil {
			return err
		}
		a.markSecondaryWritten("performance_events", pendingPerfs)
	}

	pendingCrashes := a.filterPendingSecondary("crash_events", crashEvents)
	if len(pendingCrashes) > 0 {
		if err := a.execBatch(insertCtx, `
			INSERT INTO crash_events (
				id, application_id, environment_id, agent_id, runtime, agent_version,
				error_class, message, stack_trace, attributes_json, occurred_at, ingested_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, len(pendingCrashes), func(stmt *sql.Stmt, idx int) error {
			item := pendingCrashes[idx]
			e := item.event
			_, err := stmt.ExecContext(insertCtx,
				e.ID, e.ApplicationID, e.EnvironmentID, e.AgentID,
				attrString(e.Attributes, "runtime"), attrString(e.Attributes, "agent_version"),
				attrString(e.Attributes, "error_class"), e.Message, attrString(e.Attributes, "stack_trace"),
				item.attributes, e.OccurredAt.UTC(), ingestedAt,
			)
			return err
		}); err != nil {
			return err
		}
		a.markSecondaryWritten("crash_events", pendingCrashes)
	}

	if err := a.execBatch(insertCtx, `
		INSERT INTO security_events (
			id, type, application_id, environment_id, agent_id, policy_id, policy_version,
			hook, algorithm, algorithm_canonical, severity, message, attributes_json, occurred_at, ingested_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, len(prepared), func(stmt *sql.Stmt, idx int) error {
		item := prepared[idx]
		e := item.event
		_, err := stmt.ExecContext(insertCtx,
			e.ID, e.Type, e.ApplicationID, e.EnvironmentID, e.AgentID, e.PolicyID, e.PolicyVersion,
			e.Hook, e.Algorithm, control.CanonicalAlgorithm(e.Algorithm), e.Severity, e.Message, item.attributes, e.OccurredAt.UTC(), ingestedAt,
		)
		return err
	}); err != nil {
		return err
	}

	a.clearSecondaryWritten("hook_events", hookEvents)
	a.clearSecondaryWritten("performance_events", perfEvents)
	a.clearSecondaryWritten("crash_events", crashEvents)
	return nil
}

func (a *Analytics) filterPendingSecondary(table string, items []preparedEvent) []preparedEvent {
	if len(items) == 0 {
		return nil
	}
	a.secondaryMu.Lock()
	defer a.secondaryMu.Unlock()
	if len(a.writtenSecondary) == 0 {
		return items
	}
	pending := make([]preparedEvent, 0, len(items))
	for _, item := range items {
		if _, done := a.writtenSecondary[table+":"+item.event.ID]; !done {
			pending = append(pending, item)
		}
	}
	return pending
}

func (a *Analytics) markSecondaryWritten(table string, items []preparedEvent) {
	if len(items) == 0 {
		return
	}
	a.secondaryMu.Lock()
	defer a.secondaryMu.Unlock()
	if a.writtenSecondary == nil {
		a.writtenSecondary = map[string]struct{}{}
	}
	if len(a.writtenSecondary)+len(items) > maxTrackedSecondaryWrites {
		a.writtenSecondary = map[string]struct{}{}
	}
	for _, item := range items {
		a.writtenSecondary[table+":"+item.event.ID] = struct{}{}
	}
}

func (a *Analytics) clearSecondaryWritten(table string, items []preparedEvent) {
	if len(items) == 0 {
		return
	}
	a.secondaryMu.Lock()
	defer a.secondaryMu.Unlock()
	for _, item := range items {
		delete(a.writtenSecondary, table+":"+item.event.ID)
	}
}

func (a *Analytics) execBatch(ctx context.Context, query string, count int, appendRow func(stmt *sql.Stmt, idx int) error) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for i := 0; i < count; i++ {
		if err := appendRow(stmt, i); err != nil {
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
	_, err = a.db.ExecContext(a.insertContext(ctx), `
		INSERT INTO dependency_observations (
			id, application_id, environment_id, agent_id, name, version, ecosystem,
			package_path, licenses, vulnerabilities_json, observed_at, ingested_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, dep.ID, dep.ApplicationID, environmentID, dep.AgentID, dep.Name, dep.Version, dep.Ecosystem, dep.PackagePath, licenses, string(vulnerabilitiesJSON), dep.ObservedAt.UTC(), a.now().UTC())
	return err
}

func (a *Analytics) ListEvents(ctx context.Context, query control.SecurityEventQuery) ([]control.SecurityEvent, error) {
	query = control.NormalizeSecurityEventQuery(query)
	sqlQuery := `
		SELECT id, type, application_id, environment_id, agent_id, policy_id, policy_version,
			hook, algorithm, severity, message, attributes_json, occurred_at
		FROM security_events
	`
	where, args := query.Scope.ClickHouse("application_id", nil, nil)
	addFilter := func(column string, value any) {
		args = append(args, value)
		where = append(where, column+" = ?")
	}
	if query.ID != "" {
		addFilter("id", query.ID)
	}
	if query.Type != "" {
		addFilter("type", query.Type)
	}
	if query.ApplicationID != "" {
		addFilter("application_id", query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		addFilter("environment_id", query.EnvironmentID)
	}
	if query.AgentID != "" {
		addFilter("agent_id", query.AgentID)
	}
	if query.PolicyID != "" {
		addFilter("policy_id", query.PolicyID)
	}
	if query.Severity != "" {
		addFilter("severity", query.Severity)
	}
	if query.Hook != "" {
		addFilter("hook", query.Hook)
	}
	if !query.OccurredAfter.IsZero() {
		args = append(args, query.OccurredAfter.UTC().UnixMilli())
		where = append(where, "occurred_at >= fromUnixTimestamp64Milli(?)")
	}
	if !query.OccurredBefore.IsZero() {
		args = append(args, query.OccurredBefore.UTC().UnixMilli())
		where = append(where, "occurred_at <= fromUnixTimestamp64Milli(?)")
	}
	if len(query.ExcludeIDs) > 0 {
		placeholders, excludeArgs := clickHouseIDPlaceholders(query.ExcludeIDs)
		args = append(args, excludeArgs...)
		where = append(where, fmt.Sprintf("id NOT IN (%s)", placeholders))
	}
	if !query.CursorOccurredAt.IsZero() {
		cursorMS := query.CursorOccurredAt.UTC().UnixMilli()
		if query.CursorID != "" {
			args = append(args, cursorMS, cursorMS, query.CursorID)
			where = append(where, "(occurred_at < fromUnixTimestamp64Milli(?) OR (occurred_at = fromUnixTimestamp64Milli(?) AND id < ?))")
		} else {
			args = append(args, cursorMS)
			where = append(where, "occurred_at < fromUnixTimestamp64Milli(?)")
		}
	}
	if len(where) > 0 {
		sqlQuery += ` WHERE ` + strings.Join(where, " AND ")
	}
	args = append(args, uint64(query.Limit))
	sqlQuery += ` ORDER BY occurred_at DESC, id DESC LIMIT ?`
	rows, err := a.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []control.SecurityEvent
	for rows.Next() {
		var event control.SecurityEvent
		var attributes string
		if err := rows.Scan(
			&event.ID,
			&event.Type,
			&event.ApplicationID,
			&event.EnvironmentID,
			&event.AgentID,
			&event.PolicyID,
			&event.PolicyVersion,
			&event.Hook,
			&event.Algorithm,
			&event.Severity,
			&event.Message,
			&attributes,
			&event.OccurredAt,
		); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(attributes), &event.Attributes); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (a *Analytics) DeleteEvents(ctx context.Context, ids []string) error {
	ids, err := control.NormalizeEventRecycleBinIDs(ids)
	if err != nil {
		return err
	}
	placeholders, args := clickHouseIDPlaceholders(ids)
	for _, table := range []string{"security_events", "hook_events", "performance_events", "crash_events"} {
		if _, err := a.db.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s DELETE WHERE id IN (%s)`, table, placeholders), args...); err != nil {
			return err
		}
	}
	return nil
}

func (a *Analytics) EventOverview(ctx context.Context) (control.EventOverview, error) {
	overview := control.EventOverview{
		EventsByType:     map[string]int{},
		EventsBySeverity: map[string]int{},
	}
	if err := a.db.QueryRowContext(ctx, `SELECT count() FROM security_events`).Scan(&overview.EventCount); err != nil {
		return control.EventOverview{}, err
	}
	if err := scanCounts(ctx, a.db, `SELECT type, count() FROM security_events GROUP BY type`, overview.EventsByType); err != nil {
		return control.EventOverview{}, err
	}
	if err := scanCounts(ctx, a.db, `SELECT severity, count() FROM security_events GROUP BY severity`, overview.EventsBySeverity); err != nil {
		return control.EventOverview{}, err
	}
	return overview, nil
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
			for _, table := range []struct {
				name       string
				timeColumn string
			}{
				{"security_events", "occurred_at"},
				{"hook_events", "occurred_at"},
				{"performance_events", "occurred_at"},
				{"crash_events", "occurred_at"},
				{"rule_overhead_rollups_v2", "bucket_start"},
				{"rule_overhead_rollups", "bucket_start"},
			} {
				if err := a.deleteCleanupRows(ctx, table.name, table.timeColumn, request); err != nil {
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
		FROM hook_events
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
		FROM performance_events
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
			FROM performance_events` + where + `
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
		FROM performance_events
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
	insertCtx := a.insertContext(ctx)
	return a.execBatch(insertCtx, `
		INSERT INTO rule_overhead_rollups_v2 (
			bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook,
			executions, blocked, total_ns, max_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, len(samples), func(stmt *sql.Stmt, idx int) error {
		s := samples[idx]
		bucket := s.BucketStart
		if bucket.IsZero() {
			bucket = defaultBucket
		}
		_, err := stmt.ExecContext(insertCtx,
			bucket.UTC(), s.ApplicationID, s.EnvironmentID, s.PolicyID, s.PolicyVersion,
			s.RuleID, s.Hook, s.Executions, s.Blocked, s.TotalNS, s.MaxNS,
		)
		return err
	})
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

func clickHouseIDPlaceholders(ids []string) (string, []any) {
	parts := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, "?")
		args = append(args, id)
	}
	return strings.Join(parts, ", "), args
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
