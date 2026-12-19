package storetest

import (
	"reflect"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// Telemetry is what the observability scenarios need of a store. The memory
// store and the ClickHouse analytics store both provide it, so one scenario
// holds them to the same answers.
type Telemetry struct {
	Ingest func(control.SecurityEvent) error
	Record func([]control.RuleOverheadSample) error
	Report func(control.ObservabilityQuery) (control.ObservabilityReport, error)
}

var telemetryEpoch = time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)

func (tel Telemetry) event(t *testing.T, event control.SecurityEvent) {
	t.Helper()
	event.ID = control.NewID("evt")
	if event.Message == "" {
		event.Message = "m"
	}
	if event.Severity == "" {
		event.Severity = "low"
	}
	if err := tel.Ingest(event); err != nil {
		t.Fatalf("ingest %s: %v", event.Type, err)
	}
}

func (tel Telemetry) report(t *testing.T, query control.ObservabilityQuery) control.ObservabilityReport {
	t.Helper()
	report, err := tel.Report(query)
	if err != nil {
		t.Fatalf("observability: %v", err)
	}
	return report
}

// ObservabilityDatasets feeds two applications' events and samples through a
// store and checks every dataset, the fleet-wide maximum CPU and the scope
// rules: the detection-latency percentiles (ClickHouse's interpolating
// quantile, truncated to an integer), events without a hook, and an
// application whose telemetry has conspicuous numbers the other must not see.
func ObservabilityDatasets(t *testing.T, tel Telemetry) {
	t.Helper()
	appA, appB := control.NewID("app"), control.NewID("app")
	env := control.NewID("env")
	at := func(offset time.Duration) time.Time { return telemetryEpoch.Add(offset) }
	window := func(scope ...string) control.ObservabilityQuery {
		return control.ObservabilityQuery{Scope: scope, From: at(-time.Hour), To: at(time.Hour)}
	}

	attack := func(app, hook string, latency int, offset time.Duration) {
		attributes := map[string]any{}
		if latency >= 0 {
			attributes["latency_us"] = latency
		}
		tel.event(t, control.SecurityEvent{Type: "attack", ApplicationID: app, EnvironmentID: env, Hook: hook, Attributes: attributes, OccurredAt: at(offset)})
	}
	for i, latency := range []int{300, 100, 400, 200} {
		attack(appA, "sql", latency, time.Duration(i)*time.Second)
	}
	for i, latency := range []int{9, 1, 5} {
		attack(appA, "command", latency, time.Duration(i)*time.Second)
	}
	attack(appA, "", 731, 0)       // an attack with no hook still carries a sample
	attack(appA, "sql", -1, 0)     // no latency_us: not a sample
	attack(appB, "sql", 90_000, 0) // another application's

	perf := func(app, agent, policy string, cpu float64, memory, hookP95, ruleP95 int, offset time.Duration) {
		tel.event(t, control.SecurityEvent{Type: "performance", ApplicationID: app, EnvironmentID: env, AgentID: agent, PolicyID: policy, PolicyVersion: 1, OccurredAt: at(offset),
			Attributes: map[string]any{"cpu_overhead_pct": cpu, "memory_overhead_bytes": memory, "hook_latency_p95_us": hookP95, "rule_eval_p95_us": ruleP95}})
	}
	perf(appA, "agt_a", "pol_a", 2, 1000, 70, 30, 0)
	perf(appA, "agt_a", "pol_a", 4, 3000, 90, 40, time.Second)
	perf(appB, "agt_b", "pol_b", 99, 5000, 500, 400, 0)

	sample := func(app, rule, hook string, executions, totalNS, maxNS uint64) control.RuleOverheadSample {
		return control.RuleOverheadSample{BucketStart: at(0), ApplicationID: app, EnvironmentID: env, RuleID: rule, Hook: hook, Executions: executions, Blocked: 1, TotalNS: totalNS, MaxNS: maxNS}
	}
	if err := tel.Record([]control.RuleOverheadSample{
		sample(appA, "sql_userinput", "sql", 100, 200_000, 5_000),
		sample(appA, "sql_userinput", "sql", 100, 400_000, 9_000),
		sample(appB, "b_rule", "sql", 1, 8_000_000, 8_000_000),
	}); err != nil {
		t.Fatalf("record rule overhead: %v", err)
	}

	own := tel.report(t, window(appA))
	for name, available := range map[string]bool{"rule_overhead": own.RuleOverhead.Available, "detection_latency": own.DetectionLatency.Available, "agent_overhead": own.AgentOverhead.Available, "policy_performance": own.PolicyPerformance.Available} {
		if !available {
			t.Errorf("%s should be available", name)
		}
	}
	if want := []control.RuleOverhead{{Hook: "sql", Algorithm: "sql_userinput", Executions: 200, Blocked: 2, AverageLatencyUS: 3, MaxLatencyUS: 9}}; !reflect.DeepEqual(own.RuleOverhead.Items, want) {
		t.Errorf("rule overhead:\nwant %+v\ngot  %+v", want, own.RuleOverhead.Items)
	}
	// Longest p95 first. 385 is the 95th percentile of 100..400 interpolated
	// between 300 and 400; 8 is that of 1, 5, 9 truncated from 8.6.
	wantLatency := []control.HookLatency{
		{Hook: "", Samples: 1, AverageLatencyUS: 731, P50LatencyUS: 731, P95LatencyUS: 731, MaxLatencyUS: 731},
		{Hook: "sql", Samples: 4, AverageLatencyUS: 250, P50LatencyUS: 250, P95LatencyUS: 385, MaxLatencyUS: 400},
		{Hook: "command", Samples: 3, AverageLatencyUS: 5, P50LatencyUS: 5, P95LatencyUS: 8, MaxLatencyUS: 9},
	}
	if !reflect.DeepEqual(own.DetectionLatency.Items, wantLatency) {
		t.Errorf("detection latency:\nwant %+v\ngot  %+v", wantLatency, own.DetectionLatency.Items)
	}
	if want := []control.AgentOverhead{{AgentID: "agt_a", Samples: 2, CPUOverheadPCT: 3, MemoryOverheadBytes: 2000, HookLatencyP95US: 90, RuleEvalP95US: 40}}; !reflect.DeepEqual(own.AgentOverhead.Items, want) {
		t.Errorf("agent overhead:\nwant %+v\ngot  %+v", want, own.AgentOverhead.Items)
	}
	if want := []control.PolicyPerformance{{PolicyID: "pol_a", PolicyVersion: 1, Samples: 2, CPUOverheadPCT: 3, HookLatencyP95US: 90, RuleEvalP95US: 40}}; !reflect.DeepEqual(own.PolicyPerformance.Items, want) {
		t.Errorf("policy performance:\nwant %+v\ngot  %+v", want, own.PolicyPerformance.Items)
	}
	if own.MaxAgentCPUOverheadPCT == nil || *own.MaxAgentCPUOverheadPCT != 3 {
		t.Errorf("the fleet-wide maximum sees only the caller's agents: %v", own.MaxAgentCPUOverheadPCT)
	}

	both := tel.report(t, window(appA, appB))
	if both.MaxAgentCPUOverheadPCT == nil || *both.MaxAgentCPUOverheadPCT != 99 || len(both.AgentOverhead.Items) != 2 || both.AgentOverhead.Items[0].AgentID != "agt_b" ||
		len(both.RuleOverhead.Items) != 2 || len(both.DetectionLatency.Items) != 3 || len(both.PolicyPerformance.Items) != 2 {
		t.Errorf("both applications in scope: %+v", both)
	}
	// The sql hook of both applications: five samples.
	for _, item := range both.DetectionLatency.Items {
		if item.Hook == "sql" && (item.Samples != 5 || item.MaxLatencyUS != 90_000) {
			t.Errorf("sql across both applications: %+v", item)
		}
	}

	for _, scope := range [][]string{{}, {"app_elsewhere"}} {
		hidden := tel.report(t, window(scope...))
		if !hidden.RuleOverhead.Available || !hidden.AgentOverhead.Available || !hidden.DetectionLatency.Available || !hidden.PolicyPerformance.Available {
			t.Errorf("scope %v: a source with nothing in scope is available and empty: %+v", scope, hidden)
		}
		if got := len(hidden.RuleOverhead.Items) + len(hidden.DetectionLatency.Items) + len(hidden.AgentOverhead.Items) + len(hidden.PolicyPerformance.Items); got != 0 || hidden.MaxAgentCPUOverheadPCT != nil {
			t.Errorf("scope %v saw rows: %+v", scope, hidden)
		}
	}
}

// ObservabilityWindowsCutAtMilliseconds checks that a window's bounds keep
// their fraction of a second: samples at .200 and 1.200 seconds, and the window
// [.500, 1.500) holds only the second. A bound finer than a millisecond is read
// as the millisecond it falls in.
func ObservabilityWindowsCutAtMilliseconds(t *testing.T, tel Telemetry) {
	t.Helper()
	app := control.NewID("app")
	env := control.NewID("env")
	at := func(offset time.Duration) time.Time { return telemetryEpoch.Add(offset) }
	for i, offset := range []time.Duration{200 * time.Millisecond, 1200 * time.Millisecond} {
		agent := []string{"agt_early", "agt_late"}[i]
		tel.event(t, control.SecurityEvent{Type: "performance", ApplicationID: app, EnvironmentID: env, AgentID: agent, OccurredAt: at(offset),
			Attributes: map[string]any{"cpu_overhead_pct": 1.0}})
		tel.event(t, control.SecurityEvent{Type: "attack", ApplicationID: app, EnvironmentID: env, Hook: agent, OccurredAt: at(offset), Attributes: map[string]any{"latency_us": 10}})
	}
	if err := tel.Record([]control.RuleOverheadSample{
		{BucketStart: at(200 * time.Millisecond), ApplicationID: app, EnvironmentID: env, RuleID: "early_rule", Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000},
		{BucketStart: at(1200 * time.Millisecond), ApplicationID: app, EnvironmentID: env, RuleID: "late_rule", Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000},
	}); err != nil {
		t.Fatalf("record rule overhead: %v", err)
	}
	names := func(report control.ObservabilityReport) (rules, agents, hooks []string) {
		for _, item := range report.RuleOverhead.Items {
			rules = append(rules, item.Algorithm)
		}
		for _, item := range report.AgentOverhead.Items {
			agents = append(agents, item.AgentID)
		}
		for _, item := range report.DetectionLatency.Items {
			hooks = append(hooks, item.Hook)
		}
		return
	}
	for _, tc := range []struct {
		name     string
		from, to time.Time
		want     string // early, late or none
	}{
		{"fractional bounds keep their fraction", at(500 * time.Millisecond), at(1500 * time.Millisecond), "late"},
		{"a bound inside a millisecond reads as that millisecond", at(200*time.Millisecond + 500*time.Microsecond), at(300 * time.Millisecond), "early"},
		{"the end is exclusive to the millisecond", at(0), at(200 * time.Millisecond), "none"},
	} {
		rules, agents, hooks := names(tel.report(t, control.ObservabilityQuery{Scope: []string{app}, From: tc.from, To: tc.to}))
		var want []string
		if tc.want != "none" {
			want = []string{tc.want + "_rule"}
		}
		if !reflect.DeepEqual(rules, want) {
			t.Errorf("%s: rule overhead %v, want %v", tc.name, rules, want)
		}
		wantAgents, wantHooks := []string(nil), []string(nil)
		if tc.want != "none" {
			wantAgents, wantHooks = []string{"agt_" + tc.want}, []string{"agt_" + tc.want}
		}
		if !reflect.DeepEqual(agents, wantAgents) || !reflect.DeepEqual(hooks, wantHooks) {
			t.Errorf("%s: agents %v hooks %v, want %v", tc.name, agents, hooks, wantAgents)
		}
	}
}

// RuleOverheadRowsAreOrderedCompletely records 101 versions of one policy's
// rule with identical timings: the 100-row limit must keep the same rows, the
// lowest versions, every time.
func RuleOverheadRowsAreOrderedCompletely(t *testing.T, tel Telemetry) {
	t.Helper()
	app := control.NewID("app")
	env := control.NewID("env")
	samples := make([]control.RuleOverheadSample, 0, 101)
	for version := 101; version >= 1; version-- {
		samples = append(samples, control.RuleOverheadSample{BucketStart: telemetryEpoch, ApplicationID: app, EnvironmentID: env, PolicyID: "pol_versions", PolicyVersion: uint32(version),
			RuleID: "sql_userinput", Hook: "sql", Executions: 10, TotalNS: 10_000, MaxNS: 2_000})
	}
	if err := tel.Record(samples); err != nil {
		t.Fatalf("record rule overhead: %v", err)
	}
	for range 2 {
		items := tel.report(t, control.ObservabilityQuery{Scope: []string{app}, From: telemetryEpoch.Add(-time.Hour), To: telemetryEpoch.Add(time.Hour)}).RuleOverhead.Items
		if len(items) != 100 {
			t.Fatalf("want the 100-row limit, got %d rows", len(items))
		}
		for i, item := range items {
			if item.PolicyVersion != i+1 {
				t.Fatalf("row %d is version %d: ties break by version, ascending", i, item.PolicyVersion)
			}
		}
	}
}
