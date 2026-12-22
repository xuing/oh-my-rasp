package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// observabilityRows is how many rows each dataset returns, most costly first.
const observabilityRows = 100

// Observability reads the runtime cost of protection in one snapshot: what
// events measured, purged ones left out, and the rule timings agents report.
func (s *Store) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	// A query's zero time is an open end.
	requested := func(at time.Time) *time.Time {
		if at.IsZero() {
			return nil
		}
		return &at
	}
	from, err := control.EventBoundOf(requested(query.From), "/from", false)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	to, err := control.EventBoundOf(requested(query.To), "/to", true)
	if err != nil {
		return control.ObservabilityReport{}, err
	}
	// where is the caller's scope, what the query names and its window over
	// the time column at, as conditions on one table.
	where := func(at string, conditions ...string) (string, []any) {
		clauses, args := tenancy.FromContext(ctx).PostgreSQL("application_id", conditions, nil)
		list := argList(args)
		if query.ApplicationID != "" {
			clauses = append(clauses, "application_id = "+list.add(query.ApplicationID))
		}
		if query.EnvironmentID != "" {
			clauses = append(clauses, "environment_id = "+list.add(query.EnvironmentID))
		}
		if !from.IsZero() {
			clauses = append(clauses, at+" >= "+list.add(from))
		}
		if !to.IsZero() {
			clauses = append(clauses, at+" < "+list.add(to))
		}
		return strings.Join(clauses, " AND "), list
	}
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (report control.ObservabilityReport, err error) {
		filter, args := where("bucket_start", "TRUE")
		if report.RuleOverhead, err = ruleOverhead(ctx, tx, filter, args); err != nil {
			return report, err
		}
		if err = namePolicies(ctx, tx, report.RuleOverhead); err != nil {
			return report, err
		}
		filter, args = where("occurred_at", "purged_at IS NULL")
		if report.DetectionLatency, err = detectionLatency(ctx, tx, filter, args); err != nil {
			return report, err
		}
		filter, args = where("occurred_at", "purged_at IS NULL", "type = 'performance'")
		if report.AgentOverhead, report.MaxAgentCPUOverheadPCT, err = agentOverhead(ctx, tx, filter, args); err != nil {
			return report, err
		}
		report.PolicyPerformance, err = policyPerformance(ctx, tx, filter, args)
		return report, err
	})
}

// measureSQL reads a number from an event's attributes, which are whatever its
// agent sent: NULL where the attribute is missing, no JSON number, or fails
// the condition on it. The path reads the attribute once and raises nothing,
// so no event can fail the query.
func measureSQL(attribute, condition, sqlType string) string {
	return `jsonb_path_query_first(attributes, 'strict $.` + attribute + ` ? (` + condition + `)', silent => true)::` + sqlType
}

// Whole numbers reach as far as JSON carries them exactly, 2^53.
var (
	latencySQL        = naturalSQL("latency_us") // what control.EventLatency reads
	hookLatencyP95SQL = naturalSQL("hook_latency_p95_us")
	ruleEvalP95SQL    = naturalSQL("rule_eval_p95_us")
	memoryOverheadSQL = measureSQL("memory_overhead_bytes", "@ >= -9007199254740992 && @ <= 9007199254740992 && @.floor() == @", "bigint")
	cpuOverheadSQL    = measureSQL("cpu_overhead_pct", `@.type() == "number"`, "numeric")
)

func naturalSQL(attribute string) string {
	return measureSQL(attribute, "@ >= 0 && @ <= 9007199254740992 && @.floor() == @", "bigint")
}

// averageCPUSQL averages a percentage as numeric, rounded far below what it
// means: a double precision average fails the query on one absurd but valid
// number (1e200), and so does casting an average too small for one.
const averageCPUSQL = `round(avg(cpu), 12)`

// Each query over events takes its measures out in a materialized step, so
// that what it groups and sorts is a few numbers per event, not the event's
// attributes: over a million events the latter wrote 1.4 GB of temporary
// files.

// collect runs a statement and scans every row it returns; never nil.
func collect[T any](ctx context.Context, tx *sql.Tx, statement string, args []any, scan func(*sql.Rows, *T) error) ([]T, error) {
	rows, err := tx.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []T{}
	for rows.Next() {
		var item T
		if err := scan(rows, &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ruleOverhead sums the timings per algorithm (the daemon sends the algorithm
// as rule_id), hook and, when a producer attributes samples, policy.
func ruleOverhead(ctx context.Context, tx *sql.Tx, where string, args []any) ([]control.RuleOverhead, error) {
	return collect(ctx, tx, fmt.Sprintf(`
		SELECT policy_id, policy_version, rule_id, hook,
			LEAST(sum(executions), 9223372036854775807)::bigint,
			LEAST(sum(blocked), 9223372036854775807)::bigint,
			COALESCE(sum(total_ns) / NULLIF(sum(executions), 0) / 1000, 0)::double precision AS average_us,
			max(max_ns) / 1000 AS max_us
		FROM rule_overhead_rollups WHERE %s
		GROUP BY policy_id, policy_version, rule_id, hook
		ORDER BY average_us DESC, max_us DESC, rule_id COLLATE "C", hook COLLATE "C", policy_id COLLATE "C", policy_version
		LIMIT %d`, where, observabilityRows), args, func(rows *sql.Rows, item *control.RuleOverhead) error {
		return rows.Scan(&item.PolicyID, &item.PolicyVersion, &item.Algorithm, &item.Hook, &item.Executions, &item.Blocked, &item.AverageLatencyUS, &item.MaxLatencyUS)
	})
}

// detectionLatency covers every event that reported a latency, whatever its
// type: the shipped daemon reports it on attack events.
func detectionLatency(ctx context.Context, tx *sql.Tx, where string, args []any) ([]control.HookLatency, error) {
	return collect(ctx, tx, fmt.Sprintf(`
		WITH samples AS MATERIALIZED (SELECT hook, %s AS latency FROM event_ingest_outbox WHERE %s)
		SELECT hook, count(*), avg(latency)::double precision,
			trunc(percentile_cont(0.50) WITHIN GROUP (ORDER BY latency))::bigint,
			trunc(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency))::bigint AS p95,
			max(latency)
		FROM samples WHERE latency IS NOT NULL
		GROUP BY hook ORDER BY p95 DESC, hook COLLATE "C" LIMIT %d`, latencySQL, where, observabilityRows), args, func(rows *sql.Rows, item *control.HookLatency) error {
		return rows.Scan(&item.Hook, &item.Samples, &item.AverageLatencyUS, &item.P50LatencyUS, &item.P95LatencyUS, &item.MaxLatencyUS)
	})
}

// agentOverhead also returns the highest average CPU overhead of any agent,
// which the limit does not reach: nil without a performance event.
func agentOverhead(ctx context.Context, tx *sql.Tx, where string, args []any) ([]control.AgentOverhead, *float64, error) {
	var maxCPU *float64
	items, err := collect(ctx, tx, fmt.Sprintf(`
		WITH samples AS MATERIALIZED (
			SELECT agent_id, %s AS cpu, %s AS memory, %s AS hook_p95, %s AS rule_p95 FROM event_ingest_outbox WHERE %s AND agent_id <> '')
		SELECT agent_id, count(*), COALESCE(%[6]s, 0)::double precision, COALESCE(trunc(avg(memory)), 0)::bigint,
			COALESCE(max(hook_p95), 0) AS slowest, COALESCE(max(rule_p95), 0), COALESCE(max(%[6]s) OVER (), 0)::double precision
		FROM samples GROUP BY agent_id ORDER BY slowest DESC, agent_id COLLATE "C" LIMIT %[7]d`,
		cpuOverheadSQL, memoryOverheadSQL, hookLatencyP95SQL, ruleEvalP95SQL, where, averageCPUSQL, observabilityRows), args, func(rows *sql.Rows, item *control.AgentOverhead) error {
		return rows.Scan(&item.AgentID, &item.Samples, &item.CPUOverheadPCT, &item.MemoryOverheadBytes, &item.HookLatencyP95US, &item.RuleEvalP95US, &maxCPU)
	})
	return items, maxCPU, err
}

func policyPerformance(ctx context.Context, tx *sql.Tx, where string, args []any) ([]control.PolicyPerformance, error) {
	return collect(ctx, tx, fmt.Sprintf(`
		WITH samples AS MATERIALIZED (
			SELECT policy_id, policy_version, %s AS cpu, %s AS hook_p95, %s AS rule_p95 FROM event_ingest_outbox WHERE %s AND policy_id <> '')
		SELECT policy_id, policy_version, count(*), COALESCE(%s, 0)::double precision, COALESCE(max(hook_p95), 0) AS slowest, COALESCE(max(rule_p95), 0)
		FROM samples GROUP BY policy_id, policy_version ORDER BY slowest DESC, policy_id COLLATE "C", policy_version LIMIT %d`,
		cpuOverheadSQL, hookLatencyP95SQL, ruleEvalP95SQL, where, averageCPUSQL, observabilityRows), args, func(rows *sql.Rows, item *control.PolicyPerformance) error {
		return rows.Scan(&item.PolicyID, &item.PolicyVersion, &item.Samples, &item.CPUOverheadPCT, &item.HookLatencyP95US, &item.RuleEvalP95US)
	})
}

// namePolicies sets the name of every policy that rule overhead is attributed
// to, but only where the caller may see the policy: an agent supplies the id
// with its telemetry, so an id of another application's policy must stay
// anonymous.
func namePolicies(ctx context.Context, tx *sql.Tx, items []control.RuleOverhead) error {
	var ids []string
	for _, item := range items {
		if item.PolicyID != "" {
			ids = append(ids, item.PolicyID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	statement := `SELECT id, name FROM policies WHERE id = ANY($1::text[])`
	args := []any{ids}
	if scope := tenancy.FromContext(ctx); !scope.IsAll() {
		statement += ` AND (application_id IS NULL OR application_id = ANY($2::text[]))`
		args = append(args, scope.IDs())
	}
	type policy struct{ id, name string }
	policies, err := collect(ctx, tx, statement, args, func(rows *sql.Rows, p *policy) error { return rows.Scan(&p.id, &p.name) })
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, p := range policies {
		names[p.id] = p.name
	}
	for i := range items {
		items[i].PolicyName = names[items[i].PolicyID]
	}
	return nil
}

// recordRuleOverheadSQL adds samples ($1 to $11, one array per column) to
// their rows, taken in key order, so reports that share rows wait for each
// other instead of deadlocking. An agent chooses the policy, rule and hook it
// names; they are cut to 200 characters, so none is too long for the key and
// fails the report.
const recordRuleOverheadSQL = `
	INSERT INTO rule_overhead_rollups AS held (bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook,
		executions, blocked, total_ns, max_ns)
	SELECT bucket_start, application_id, environment_id, left(policy_id, 200), policy_version, left(rule_id, 200), left(hook, 200),
		sum(executions), sum(blocked), sum(total_ns), max(max_ns)
	FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::integer[], $6::text[], $7::text[],
		$8::bigint[], $9::bigint[], $10::bigint[], $11::bigint[])
		AS r(bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook, executions, blocked, total_ns, max_ns)
	GROUP BY 1, 2, 3, 4, 5, 6, 7
	ORDER BY 1, 2, 3, 4, 5, 6, 7
	ON CONFLICT (bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook) DO UPDATE SET
		executions = held.executions + EXCLUDED.executions,
		blocked = held.blocked + EXCLUDED.blocked,
		total_ns = held.total_ns + EXCLUDED.total_ns,
		max_ns = GREATEST(held.max_ns, EXCLUDED.max_ns)`

// RecordRuleOverhead adds the rule timings an agent reports to the minute
// each names, or to the current one.
func (s *Store) RecordRuleOverhead(ctx context.Context, samples []control.RuleOverheadSample) error {
	if len(samples) == 0 {
		return nil
	}
	var (
		buckets                                       []time.Time
		applications, environments, policies, rules   []string
		hooks                                         []string
		versions, executions, blocked, totalNS, maxNS []uint64
	)
	for _, sample := range samples {
		bucket := sample.BucketStart
		if bucket.IsZero() {
			bucket = s.now()
		}
		buckets = append(buckets, bucket.UTC().Truncate(time.Minute))
		applications, environments = append(applications, sample.ApplicationID), append(environments, sample.EnvironmentID)
		policies, versions = append(policies, sample.PolicyID), append(versions, uint64(sample.PolicyVersion))
		rules, hooks = append(rules, sample.RuleID), append(hooks, sample.Hook)
		executions, blocked = append(executions, sample.Executions), append(blocked, sample.Blocked)
		totalNS, maxNS = append(totalNS, sample.TotalNS), append(maxNS, sample.MaxNS)
	}
	return s.transact(ctx, agent, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, recordRuleOverheadSQL, buckets, applications, environments, policies, versions, rules, hooks, executions, blocked, totalNS, maxNS)
		return err
	})
}
