package clickhouse

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

func TestAnalyticsIntegrationClickHouseWorkflow(t *testing.T) {
	dsn := os.Getenv("OHMYRASP_CLICKHOUSE_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_CLICKHOUSE_TEST_DSN to run clickhouse integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := sql.Open("clickhouse", dsn)
	if err != nil {
		t.Fatalf("open clickhouse: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping clickhouse: %v", err)
	}
	if err := migrations.Apply(ctx, db, migrations.ClickHouse); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}

	now := func() time.Time { return time.Date(2026, 5, 31, 13, 0, 0, 0, time.UTC) }
	analytics := NewAnalytics(db, now)
	suffix := time.Now().UnixNano()
	appID := fmt.Sprintf("app_ch_%d", suffix)
	envID := fmt.Sprintf("env_ch_%d", suffix)
	agentID := fmt.Sprintf("agt_ch_%d", suffix)
	policyID := fmt.Sprintf("pol_ch_%d", suffix)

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
			Attributes:    map[string]any{"path": "/checkout"},
			OccurredAt:    now(),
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
	for _, event := range events {
		if err := analytics.IngestEvent(ctx, event); err != nil {
			t.Fatalf("ingest %s: %v", event.Type, err)
		}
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

	attacks, err := analytics.ListEvents(ctx, control.SecurityEventQuery{
		Type:          "attack",
		ApplicationID: appID,
		EnvironmentID: envID,
		AgentID:       agentID,
		PolicyID:      policyID,
		Severity:      "critical",
		Hook:          "sql",
		Limit:         1,
	})
	if err != nil {
		t.Fatalf("list attack events: %v", err)
	}
	if len(attacks) != 1 || attacks[0].ID != events[0].ID {
		t.Fatalf("expected filtered attack event %s in %#v", events[0].ID, attacks)
	}
	for _, check := range []struct {
		scope []string
		want  int
	}{
		{[]string{appID, "other"}, 1}, {[]string{"other"}, 0}, {[]string{}, 0},
	} {
		rows, err := analytics.ListEvents(ctx, control.SecurityEventQuery{Scope: check.scope, ID: events[0].ID, IncludeDeleted: true, Limit: 1})
		if err != nil || len(rows) != check.want {
			t.Fatalf("scoped ID lookup: %v %v", rows, err)
		}
	}
	assertTableHasID(t, ctx, db, "hook_events", events[1].ID)
	assertTableHasID(t, ctx, db, "performance_events", events[2].ID)
	assertTableHasID(t, ctx, db, "crash_events", events[3].ID)
	assertTableHasID(t, ctx, db, "dependency_observations", fmt.Sprintf("dep_ch_%d", suffix))
	assertDependencyObservationMetadata(t, ctx, db, fmt.Sprintf("dep_ch_%d", suffix))

	window := control.ObservabilityQuery{ApplicationID: appID, EnvironmentID: envID, From: now().Add(-time.Hour), To: now().Add(time.Hour)}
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
	latency := report.DetectionLatency.Items
	if len(latency) != 1 || latency[0].Hook != "command" || latency[0].Samples != 1 || latency[0].P50LatencyUS != 731 || latency[0].P95LatencyUS != 731 {
		t.Fatalf("unexpected detection latency: %#v", latency)
	}
	if items := report.AgentOverhead.Items; len(items) != 1 || items[0].AgentID != agentID || items[0].HookLatencyP95US != 240 {
		t.Fatalf("unexpected agent overhead: %#v", items)
	}
	if items := report.PolicyPerformance.Items; len(items) != 1 || items[0].PolicyID != policyID || items[0].RuleEvalP95US != 120 {
		t.Fatalf("unexpected policy performance: %#v", items)
	}

	// The window is [from, to) and the environment filter reaches every dataset.
	for name, narrowed := range map[string]control.ObservabilityQuery{
		"window ends before the samples": {ApplicationID: appID, From: now().Add(-2 * time.Hour), To: now()},
		"window starts after the events": {ApplicationID: appID, From: now().Add(10 * time.Second), To: now().Add(time.Hour)},
		"another environment":            {ApplicationID: appID, EnvironmentID: "env_other", From: now().Add(-time.Hour), To: now().Add(time.Hour)},
		"another application":            {ApplicationID: appID + "_other", From: now().Add(-time.Hour), To: now().Add(time.Hour)},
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
	if exclusive, err := analytics.Observability(ctx, control.ObservabilityQuery{ApplicationID: appID, From: now().Add(-time.Hour), To: now()}); err != nil || len(exclusive.RuleOverhead.Items) != 0 {
		t.Fatalf("a sample at the exclusive end counted: %#v %v", exclusive.RuleOverhead.Items, err)
	}
	// Scope applies without an application filter.
	if scoped, err := analytics.Observability(ctx, control.ObservabilityQuery{Scope: []string{"app_unrelated"}, From: now().Add(-time.Hour), To: now().Add(time.Hour)}); err != nil || len(scoped.RuleOverhead.Items)+len(scoped.DetectionLatency.Items) != 0 {
		t.Fatalf("scoped query leaked rows: %#v %v", scoped, err)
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

func containsEvent(events []control.SecurityEvent, id string) bool {
	for _, event := range events {
		if event.ID == id {
			return true
		}
	}
	return false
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
