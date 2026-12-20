package clickhouse

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

func TestAnalyticsIntegrationClickHouseWorkflow(t *testing.T) {
	ctx, db := openAnalyticsDB(t)
	now := func() time.Time { return time.Date(2026, 5, 31, 13, 0, 0, 0, time.UTC) }
	analytics := NewAnalytics(db, now)
	suffix := time.Now().UnixNano()
	appID := fmt.Sprintf("app_ch_%d", suffix)
	envID := fmt.Sprintf("env_ch_%d", suffix)
	agentID := fmt.Sprintf("agt_ch_%d", suffix)
	policyID := fmt.Sprintf("pol_ch_%d", suffix)

	foreignApp := appID + "_foreign"
	events := []control.SecurityEvent{
		{
			ID:            fmt.Sprintf("evt_attack_%d", suffix),
			Type:          "attack",
			ApplicationID: appID,
			EnvironmentID: envID,
			AgentID:       agentID,
			PolicyID:      policyID,
			PolicyVersion: 3,
			Hook:          "sql",
			Algorithm:     "sql_userinput",
			Severity:      "critical",
			Message:       "tautology detected",
			// The shipped daemon reports latency_us on attacks.
			Attributes: map[string]any{"path": "/checkout", "latency_us": 640},
			OccurredAt: now(),
		},
		{
			ID:            fmt.Sprintf("evt_hook_%d", suffix),
			Type:          "hook",
			ApplicationID: appID,
			EnvironmentID: envID,
			AgentID:       agentID,
			PolicyID:      policyID,
			PolicyVersion: 3,
			Hook:          "command",
			Algorithm:     "command_userinput",
			Severity:      "medium",
			Message:       "command hook observed",
			Attributes: map[string]any{
				"class_name":  "java.lang.ProcessBuilder",
				"method_name": "start",
				"action":      "log",
				"latency_us":  731,
			},
			OccurredAt: now().Add(time.Second),
		},
		{
			ID:            fmt.Sprintf("evt_perf_%d", suffix),
			Type:          "performance",
			ApplicationID: appID,
			EnvironmentID: envID,
			AgentID:       agentID,
			PolicyID:      policyID,
			PolicyVersion: 3,
			Severity:      "low",
			Message:       "agent overhead sample",
			Attributes: map[string]any{
				"cpu_overhead_pct":      1.75,
				"memory_overhead_bytes": 524288,
				"hook_latency_p50_us":   55,
				"hook_latency_p95_us":   240,
				"rule_eval_p95_us":      120,
			},
			OccurredAt: now().Add(2 * time.Second),
		},
		{
			ID:            fmt.Sprintf("evt_crash_%d", suffix),
			Type:          "crash",
			ApplicationID: appID,
			EnvironmentID: envID,
			AgentID:       agentID,
			Severity:      "high",
			Message:       "agent crashed",
			Attributes: map[string]any{
				"runtime":       "java",
				"agent_version": "1.0.0",
				"error_class":   "NullPointerException",
				"stack_trace":   "stack",
			},
			OccurredAt: now().Add(3 * time.Second),
		},
	}
	// Another application's telemetry, conspicuous in every dataset.
	events = append(events,
		control.SecurityEvent{
			ID: fmt.Sprintf("evt_foreign_perf_%d", suffix), Type: "performance", ApplicationID: foreignApp, EnvironmentID: envID,
			AgentID: "agt_foreign", PolicyID: "pol_foreign", PolicyVersion: 1, Severity: "low", Message: "m", OccurredAt: now().Add(2 * time.Second),
			Attributes: map[string]any{"cpu_overhead_pct": 99.5, "memory_overhead_bytes": 1, "hook_latency_p95_us": 9000, "rule_eval_p95_us": 9000},
		},
		control.SecurityEvent{
			ID: fmt.Sprintf("evt_foreign_attack_%d", suffix), Type: "attack", ApplicationID: foreignApp, EnvironmentID: envID,
			Hook: "foreign_hook", Severity: "low", Message: "m", OccurredAt: now(), Attributes: map[string]any{"latency_us": 88000},
		},
	)
	projected := make([]control.ProjectedEvent, len(events))
	retractions := make([]control.EventRetraction, len(events))
	for i, event := range events {
		projected[i] = control.ProjectedEvent{SecurityEvent: event, Generation: nextGeneration()}
		retractions[i] = retractionOf(projected[i])
	}
	if err := analytics.ProjectEvents(ctx, projected); err != nil {
		t.Fatalf("project events: %v", err)
	}
	if err := analytics.IngestDependency(ctx, control.Dependency{
		ID:            fmt.Sprintf("dep_ch_%d", suffix),
		ApplicationID: appID,
		AgentID:       agentID,
		Name:          "spring-web",
		Version:       "6.2.0",
		Ecosystem:     "maven",
		PackagePath:   "org/springframework/spring-web/6.2.0/spring-web-6.2.0.jar",
		Licenses:      []string{"Apache-2.0"},
		Vulnerabilities: []control.DependencyVulnerability{{
			ID:             "CVE-2026-0001",
			Severity:       "critical",
			KnownExploited: true,
			FixedVersion:   "6.2.1",
		}},
		ObservedAt: now(),
	}, envID); err != nil {
		t.Fatalf("ingest dependency: %v", err)
	}
	if err := analytics.RecordRuleOverhead(ctx, RuleOverheadSample{
		BucketStart:   now(),
		ApplicationID: foreignApp,
		EnvironmentID: envID,
		RuleID:        "foreign_rule",
		Hook:          "sql",
		Executions:    1,
		TotalNS:       99_000_000,
		MaxNS:         99_000_000,
	}); err != nil {
		t.Fatalf("record foreign overhead: %v", err)
	}
	if err := analytics.RecordRuleOverhead(ctx, RuleOverheadSample{
		BucketStart:   now(),
		ApplicationID: appID,
		EnvironmentID: envID,
		PolicyID:      policyID,
		PolicyVersion: 3,
		RuleID:        "rul_sql",
		Hook:          "sql",
		Executions:    1000,
		Blocked:       12,
		TotalNS:       42_500_000,
		MaxNS:         900_000,
	}); err != nil {
		t.Fatalf("record overhead: %v", err)
	}

	assertTableHasID(t, ctx, db, "security_events", events[0].ID)
	assertTableHasID(t, ctx, db, "hook_events", events[1].ID)
	assertTableHasID(t, ctx, db, "performance_events", events[2].ID)
	assertTableHasID(t, ctx, db, "crash_events", events[3].ID)
	assertTableHasID(t, ctx, db, "dependency_observations", fmt.Sprintf("dep_ch_%d", suffix))
	assertDependencyObservationMetadata(t, ctx, db, fmt.Sprintf("dep_ch_%d", suffix))

	window := control.ObservabilityQuery{Scope: tenancy.All(), ApplicationID: appID, EnvironmentID: envID, From: now().Add(-time.Hour), To: now().Add(time.Hour)}
	report, err := analytics.Observability(ctx, window)
	if err != nil {
		t.Fatalf("observability: %v", err)
	}
	if !report.RuleOverhead.Available || !report.DetectionLatency.Available || !report.AgentOverhead.Available || !report.PolicyPerformance.Available {
		t.Fatalf("expected every dataset available: %#v", report)
	}
	overhead := report.RuleOverhead.Items
	if len(overhead) != 1 || overhead[0].Algorithm != "rul_sql" || overhead[0].PolicyID != policyID || overhead[0].PolicyVersion != 3 ||
		overhead[0].Executions != 1000 || overhead[0].Blocked != 12 || overhead[0].AverageLatencyUS != 42.5 || overhead[0].MaxLatencyUS != 900 {
		t.Fatalf("unexpected rule overhead: %#v", overhead)
	}
	// The attack's 640 and the hook event's 731 are both samples, whatever the type.
	latency := report.DetectionLatency.Items
	if len(latency) != 2 || latency[0].Hook != "command" || latency[0].Samples != 1 || latency[0].P50LatencyUS != 731 || latency[0].P95LatencyUS != 731 ||
		latency[1].Hook != "sql" || latency[1].Samples != 1 || latency[1].P50LatencyUS != 640 || latency[1].MaxLatencyUS != 640 {
		t.Fatalf("unexpected detection latency: %#v", latency)
	}
	if report.MaxAgentCPUOverheadPCT == nil || *report.MaxAgentCPUOverheadPCT != 1.75 {
		t.Fatalf("the maximum agent CPU is the application's own: %v", report.MaxAgentCPUOverheadPCT)
	}
	if items := report.AgentOverhead.Items; len(items) != 1 || items[0].AgentID != agentID || items[0].HookLatencyP95US != 240 {
		t.Fatalf("unexpected agent overhead: %#v", items)
	}
	if items := report.PolicyPerformance.Items; len(items) != 1 || items[0].PolicyID != policyID || items[0].RuleEvalP95US != 120 {
		t.Fatalf("unexpected policy performance: %#v", items)
	}

	// The window is [from, to) and the environment filter reaches every dataset.
	for name, narrowed := range map[string]control.ObservabilityQuery{
		"window ends before the samples": {Scope: tenancy.All(), ApplicationID: appID, From: now().Add(-2 * time.Hour), To: now()},
		"window starts after the events": {Scope: tenancy.All(), ApplicationID: appID, From: now().Add(10 * time.Second), To: now().Add(time.Hour)},
		"another environment":            {Scope: tenancy.All(), ApplicationID: appID, EnvironmentID: "env_other", From: now().Add(-time.Hour), To: now().Add(time.Hour)},
		"another application":            {Scope: tenancy.All(), ApplicationID: appID + "_other", From: now().Add(-time.Hour), To: now().Add(time.Hour)},
	} {
		empty, err := analytics.Observability(ctx, narrowed)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := len(empty.RuleOverhead.Items) + len(empty.DetectionLatency.Items) + len(empty.AgentOverhead.Items) + len(empty.PolicyPerformance.Items); got != 0 {
			t.Fatalf("%s: expected no rows, got %#v", name, empty)
		}
		if !empty.RuleOverhead.Available || !empty.AgentOverhead.Available {
			t.Fatalf("%s: an empty window is still available: %#v", name, empty)
		}
	}
	// Samples that start exactly at "to" are outside the window.
	if exclusive, err := analytics.Observability(ctx, control.ObservabilityQuery{Scope: tenancy.All(), ApplicationID: appID, From: now().Add(-time.Hour), To: now()}); err != nil || len(exclusive.RuleOverhead.Items) != 0 {
		t.Fatalf("a sample at the exclusive end counted: %#v %v", exclusive.RuleOverhead.Items, err)
	}
	// Scope applies without an application filter, to every dataset and to the
	// maximum CPU, which is taken over the agents in scope only.
	wide := control.ObservabilityQuery{From: now().Add(-time.Hour), To: now().Add(time.Hour)}
	for name, scope := range map[string]tenancy.Scope{"unrelated": tenancy.Only("app_unrelated"), "restricted to nothing": tenancy.Only()} {
		wide.Scope = scope
		hidden, err := analytics.Observability(ctx, wide)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := len(hidden.RuleOverhead.Items) + len(hidden.DetectionLatency.Items) + len(hidden.AgentOverhead.Items) + len(hidden.PolicyPerformance.Items); got != 0 ||
			hidden.MaxAgentCPUOverheadPCT != nil || !hidden.AgentOverhead.Available {
			t.Fatalf("%s: scoped query leaked rows: %#v", name, hidden)
		}
	}
	wide.Scope = tenancy.Only(appID)
	if own, err := analytics.Observability(ctx, wide); err != nil || own.MaxAgentCPUOverheadPCT == nil || *own.MaxAgentCPUOverheadPCT != 1.75 ||
		len(own.AgentOverhead.Items) != 1 || len(own.PolicyPerformance.Items) != 1 || len(own.RuleOverhead.Items) != 1 || len(own.DetectionLatency.Items) != 2 {
		t.Fatalf("scoped to the application, the foreign telemetry stays out: %#v %v", own, err)
	}
	wide.Scope = tenancy.Only(appID, foreignApp)
	if both, err := analytics.Observability(ctx, wide); err != nil || both.MaxAgentCPUOverheadPCT == nil || *both.MaxAgentCPUOverheadPCT != 99.5 ||
		len(both.AgentOverhead.Items) != 2 || both.AgentOverhead.Items[0].AgentID != "agt_foreign" || len(both.RuleOverhead.Items) != 2 || len(both.DetectionLatency.Items) != 3 {
		t.Fatalf("scoped to both applications: %#v %v", both, err)
	}

	// A failing source makes its dataset unavailable, not empty.
	broken := NewAnalytics(brokenDB(t), now)
	down, err := broken.Observability(ctx, window)
	if err != nil {
		t.Fatalf("broken observability: %v", err)
	}
	if down.RuleOverhead.Available || down.DetectionLatency.Available || down.AgentOverhead.Available || down.PolicyPerformance.Available ||
		down.RuleOverhead.Items == nil || down.MaxAgentCPUOverheadPCT != nil {
		t.Fatalf("expected every dataset unavailable with empty items: %#v", down)
	}

	// Retracting every event leaves nothing to read, and no data row behind.
	if err := analytics.RetractEvents(ctx, retractions); err != nil {
		t.Fatalf("retract events: %v", err)
	}
	for _, app := range []string{appID, foreignApp} {
		for _, table := range []string{"security_events", "hook_events", "performance_events", "crash_events"} {
			if live := liveRows(t, ctx, db, table, app); live != 0 {
				t.Fatalf("expected %s to show no retracted event of %s, %d left", table, app, live)
			}
			if data := dataRows(t, ctx, db, table, app); data != 0 {
				t.Fatalf("expected %s to keep no data row of a retracted event of %s, %d left", table, app, data)
			}
		}
	}
	if tombstones := tombstoneRows(t, ctx, db, "security_events", appID) + tombstoneRows(t, ctx, db, "security_events", foreignApp); tombstones != uint64(len(events)) {
		t.Fatalf("expected one tombstone per retracted generation in security_events, got %d", tombstones)
	}
	gone, err := analytics.Observability(ctx, window)
	if err != nil || len(gone.DetectionLatency.Items)+len(gone.AgentOverhead.Items)+len(gone.PolicyPerformance.Items) != 0 || gone.MaxAgentCPUOverheadPCT != nil {
		t.Fatalf("expected no event telemetry after the retraction: %#v %v", gone, err)
	}
}

// brokenDB is a ClickHouse connection whose queries all fail.
func brokenDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("clickhouse", "clickhouse://nobody:nothing@127.0.0.1:1?dial_timeout=1s")
	if err != nil {
		t.Fatalf("open broken clickhouse: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func assertTableHasID(t *testing.T, ctx context.Context, db *sql.DB, table string, id string) {
	t.Helper()
	var count uint64
	if err := db.QueryRowContext(ctx, fmt.Sprintf("SELECT count() FROM %s WHERE id = ?", table), id).Scan(&count); err != nil {
		t.Fatalf("count %s id %s: %v", table, id, err)
	}
	if count == 0 {
		t.Fatalf("expected %s to contain id %s", table, id)
	}
}

func assertDependencyObservationMetadata(t *testing.T, ctx context.Context, db *sql.DB, id string) {
	t.Helper()
	var packagePath string
	var vulnerabilitiesJSON string
	if err := db.QueryRowContext(ctx, `
		SELECT package_path, vulnerabilities_json
		FROM dependency_observations
		WHERE id = ?
		ORDER BY ingested_at DESC
		LIMIT 1
	`, id).Scan(&packagePath, &vulnerabilitiesJSON); err != nil {
		t.Fatalf("dependency observation metadata %s: %v", id, err)
	}
	if packagePath == "" || !strings.Contains(vulnerabilitiesJSON, "critical") {
		t.Fatalf("expected dependency metadata in ClickHouse, got package_path=%q vulnerabilities=%q", packagePath, vulnerabilitiesJSON)
	}
}

// clickHouseTelemetry runs the shared observability scenarios against a real
// ClickHouse, the same ones the memory store passes.
func clickHouseTelemetry(t *testing.T) storetest.Telemetry {
	t.Helper()
	_, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	return storetest.Telemetry{
		Ingest: func(event control.SecurityEvent) error { return project(context.Background(), analytics, event) },
		Record: func(samples []control.RuleOverheadSample) error {
			return analytics.RecordRuleOverheads(context.Background(), samples)
		},
		Report: func(query control.ObservabilityQuery) (control.ObservabilityReport, error) {
			return analytics.Observability(context.Background(), query)
		},
	}
}

// project writes events as a delivery does, each under a generation of its own.
func project(ctx context.Context, analytics *Analytics, events ...control.SecurityEvent) error {
	projected := make([]control.ProjectedEvent, len(events))
	for i, event := range events {
		if event.ID == "" {
			event.ID = control.NewID("evt")
		}
		projected[i] = control.ProjectedEvent{SecurityEvent: event, Generation: nextGeneration()}
	}
	return analytics.ProjectEvents(ctx, projected)
}

func TestClickHouseObservabilityDatasets(t *testing.T) {
	storetest.ObservabilityDatasets(t, clickHouseTelemetry(t))
}

func TestClickHouseObservabilityWindowsCutAtMilliseconds(t *testing.T) {
	storetest.ObservabilityWindowsCutAtMilliseconds(t, clickHouseTelemetry(t))
}

func TestClickHouseObservabilityWindowsBeforeTheEpoch(t *testing.T) {
	storetest.ObservabilityWindowsBeforeTheEpoch(t, clickHouseTelemetry(t))
}

func TestClickHouseDetectionLatencyQuantiles(t *testing.T) {
	storetest.DetectionLatencyQuantiles(t, clickHouseTelemetry(t))
}

func TestClickHouseRuleOverheadRowsAreOrderedCompletely(t *testing.T) {
	storetest.RuleOverheadRowsAreOrderedCompletely(t, clickHouseTelemetry(t))
}

// openScratchDatabase creates a database of its own, named at random, and opens
// a connection to it that cannot fall back to the database of the test DSN
// whichever way the DSN names it (in the path or as a parameter). It checks
// the connection's current database before returning, so nothing the test then
// migrates, inserts or drops can land anywhere else, and drops the database
// when the test ends.
func openScratchDatabase(t *testing.T) *sql.DB {
	t.Helper()
	dsn := testenv.Require(t, testenv.ClickHouseDSN)
	options, err := clickhouse.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse the test DSN: %v", err)
	}
	owner := clickhouse.OpenDB(options)
	t.Cleanup(func() { _ = owner.Close() })

	name := fmt.Sprintf("analytics_scratch_%016x", rand.Uint64())
	if _, err := owner.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := owner.ExecContext(context.Background(), "DROP DATABASE "+name); err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
	})

	scratch := *options
	scratch.Auth.Database = name
	db := clickhouse.OpenDB(&scratch)
	t.Cleanup(func() { _ = db.Close() })
	var current string
	if err := db.QueryRowContext(t.Context(), "SELECT currentDatabase()").Scan(&current); err != nil {
		t.Fatalf("current database: %v", err)
	}
	if current != name {
		t.Fatalf("the scratch connection is on database %q, not %q: refusing to migrate or drop anything", current, name)
	}
	return db
}

func TestClickHouseScratchDatabaseIsNotTheTestDatabase(t *testing.T) {
	db := openScratchDatabase(t)
	var current string
	if err := db.QueryRowContext(t.Context(), "SELECT currentDatabase()").Scan(&current); err != nil {
		t.Fatal(err)
	}
	options, err := clickhouse.ParseDSN(os.Getenv("OHMYRASP_CLICKHOUSE_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	if current == options.Auth.Database {
		t.Fatalf("the scratch connection is on the test database %q", current)
	}
}

// A dataset whose table cannot be read is unavailable while the others, and
// the maximum CPU that rides on agent overhead, keep answering with their own
// rows.
func TestClickHouseObservabilityDatasetsFailIndependently(t *testing.T) {
	rules := []control.RuleOverhead{{Hook: "sql", Algorithm: "sql_userinput", Executions: 1, AverageLatencyUS: 1, MaxLatencyUS: 1}}
	latency := []control.HookLatency{{Hook: "sql", Samples: 1, AverageLatencyUS: 42, P50LatencyUS: 42, P95LatencyUS: 42, MaxLatencyUS: 42}}
	agents := []control.AgentOverhead{{AgentID: "agt", Samples: 1, CPUOverheadPCT: 5}}
	policies := []control.PolicyPerformance{{PolicyID: "pol", PolicyVersion: 1, Samples: 1, CPUOverheadPCT: 5}}
	cpu := 5.0
	for _, tc := range []struct {
		dropped string
		want    control.ObservabilityReport
	}{
		{"rule_overhead_rollups_v2", control.ObservabilityReport{
			RuleOverhead:           control.Dataset[control.RuleOverhead]{Items: []control.RuleOverhead{}},
			DetectionLatency:       control.Dataset[control.HookLatency]{Available: true, Items: latency},
			AgentOverhead:          control.Dataset[control.AgentOverhead]{Available: true, Items: agents},
			PolicyPerformance:      control.Dataset[control.PolicyPerformance]{Available: true, Items: policies},
			MaxAgentCPUOverheadPCT: &cpu,
		}},
		{"performance_events", control.ObservabilityReport{
			RuleOverhead:      control.Dataset[control.RuleOverhead]{Available: true, Items: rules},
			DetectionLatency:  control.Dataset[control.HookLatency]{Available: true, Items: latency},
			AgentOverhead:     control.Dataset[control.AgentOverhead]{Items: []control.AgentOverhead{}},
			PolicyPerformance: control.Dataset[control.PolicyPerformance]{Items: []control.PolicyPerformance{}},
		}},
		{"security_events", control.ObservabilityReport{
			RuleOverhead:           control.Dataset[control.RuleOverhead]{Available: true, Items: rules},
			DetectionLatency:       control.Dataset[control.HookLatency]{Items: []control.HookLatency{}},
			AgentOverhead:          control.Dataset[control.AgentOverhead]{Available: true, Items: agents},
			PolicyPerformance:      control.Dataset[control.PolicyPerformance]{Available: true, Items: policies},
			MaxAgentCPUOverheadPCT: &cpu,
		}},
	} {
		t.Run(tc.dropped, func(t *testing.T) {
			db := openScratchDatabase(t)
			if err := migrations.Apply(t.Context(), db, migrations.ClickHouse); err != nil {
				t.Fatalf("apply migrations: %v", err)
			}
			analytics := NewAnalytics(db, time.Now)
			at := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)
			if err := project(t.Context(), analytics, control.SecurityEvent{ID: "evt_a", Type: "attack", ApplicationID: "app", EnvironmentID: "env", Hook: "sql", Severity: "low", Message: "m", OccurredAt: at, Attributes: map[string]any{"latency_us": 42}}); err != nil {
				t.Fatal(err)
			}
			if err := project(t.Context(), analytics, control.SecurityEvent{ID: "evt_p", Type: "performance", ApplicationID: "app", EnvironmentID: "env", AgentID: "agt", PolicyID: "pol", PolicyVersion: 1, Severity: "low", Message: "m", OccurredAt: at, Attributes: map[string]any{"cpu_overhead_pct": 5.0}}); err != nil {
				t.Fatal(err)
			}
			if err := analytics.RecordRuleOverheads(t.Context(), []control.RuleOverheadSample{{BucketStart: at, ApplicationID: "app", EnvironmentID: "env", RuleID: "sql_userinput", Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000}}); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(t.Context(), "DROP TABLE "+tc.dropped); err != nil {
				t.Fatal(err)
			}

			report, err := analytics.Observability(t.Context(), control.ObservabilityQuery{Scope: tenancy.All(), From: at.Add(-time.Hour), To: at.Add(time.Hour)})
			if err != nil {
				t.Fatalf("one unreadable table must not fail the report: %v", err)
			}
			if !reflect.DeepEqual(report, tc.want) {
				t.Errorf("report:\nwant %+v\ngot  %+v", tc.want, report)
			}
		})
	}
}
