package clickhouse

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// telemetry is what the observability scenarios need of analytics: a way to
// add events and rule-overhead samples and to read the report. The ClickHouse
// analytics store provides it.
type telemetry struct {
	Ingest func(control.SecurityEvent) error
	Record func([]control.RuleOverheadSample) error
	Report func(control.ObservabilityQuery) (control.ObservabilityReport, error)
}

var telemetryEpoch = time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)

func (tel telemetry) event(t *testing.T, event control.SecurityEvent) {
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

func (tel telemetry) report(t *testing.T, query control.ObservabilityQuery) control.ObservabilityReport {
	t.Helper()
	report, err := tel.Report(query)
	if err != nil {
		t.Fatalf("observability: %v", err)
	}
	return report
}

// TestClickHouseObservabilityDatasets feeds two applications' events and
// samples through the analytics store and checks every dataset, the fleet-wide
// maximum CPU and the scope rules: the detection-latency percentiles (ClickHouse's
// interpolating quantile, truncated to an integer), events without a hook, and
// an application whose telemetry has conspicuous numbers the other must not
// see.
func TestClickHouseObservabilityDatasets(t *testing.T) {
	tel := clickHouseTelemetry(t)
	appA, appB := control.NewID("app"), control.NewID("app")
	env := control.NewID("env")
	at := func(offset time.Duration) time.Time { return telemetryEpoch.Add(offset) }
	window := func(scope ...string) control.ObservabilityQuery {
		return control.ObservabilityQuery{Scope: tenancy.Only(scope...), From: at(-time.Hour), To: at(time.Hour)}
	}

	attack := func(app, hook string, latency int, offset time.Duration) {
		attributes := map[string]any{}
		if latency >= 0 {
			attributes["latency_us"] = latency
		}
		tel.event(t, control.SecurityEvent{Type: "attack", ApplicationID: app, EnvironmentID: env, Hook: hook, Attributes: attributes, OccurredAt: storetest.EventTime(at(offset))})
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
		tel.event(t, control.SecurityEvent{Type: "performance", ApplicationID: app, EnvironmentID: env, AgentID: agent, PolicyID: policy, PolicyVersion: 1, OccurredAt: storetest.EventTime(at(offset)),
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

// seedEarlyAndLate stores one sample of every dataset at .200 seconds ("early")
// and another at 1.200 seconds ("late") after telemetryEpoch, told apart by
// their rule, agent, hook and policy names and by their CPU overhead, 1.0 and
// 7.5. It returns the application they belong to.
func (tel telemetry) seedEarlyAndLate(t *testing.T) (applicationID string) {
	t.Helper()
	app := control.NewID("app")
	env := control.NewID("env")
	at := func(offset time.Duration) time.Time { return telemetryEpoch.Add(offset) }
	for _, sample := range []struct {
		name   string
		offset time.Duration
		cpu    float64
	}{{"early", 200 * time.Millisecond, 1.0}, {"late", 1200 * time.Millisecond, 7.5}} {
		tel.event(t, control.SecurityEvent{Type: "performance", ApplicationID: app, EnvironmentID: env, AgentID: "agt_" + sample.name, PolicyID: "pol_" + sample.name, PolicyVersion: 1,
			OccurredAt: storetest.EventTime(at(sample.offset)), Attributes: map[string]any{"cpu_overhead_pct": sample.cpu}})
		tel.event(t, control.SecurityEvent{Type: "attack", ApplicationID: app, EnvironmentID: env, Hook: sample.name, OccurredAt: storetest.EventTime(at(sample.offset)), Attributes: map[string]any{"latency_us": 10}})
		if err := tel.Record([]control.RuleOverheadSample{{BucketStart: at(sample.offset), ApplicationID: app, EnvironmentID: env, RuleID: sample.name + "_rule", Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000}}); err != nil {
			t.Fatalf("record rule overhead: %v", err)
		}
	}
	return app
}

// requireSamples checks that a report holds exactly the early and late samples
// named in want (each of "early" and "late"), in every dataset and in the
// maximum agent CPU.
func requireSamples(t *testing.T, name string, report control.ObservabilityReport, want ...string) {
	t.Helper()
	var rules, hooks, agents, policies []string
	maxCPU := map[string]float64{"early": 1.0, "late": 7.5}
	var wantMax *float64
	for _, sample := range want {
		rules, hooks = append(rules, sample+"_rule"), append(hooks, sample)
		agents, policies = append(agents, "agt_"+sample), append(policies, "pol_"+sample)
		if wantMax == nil || maxCPU[sample] > *wantMax {
			cpu := maxCPU[sample]
			wantMax = &cpu
		}
	}
	var gotRules, gotHooks, gotAgents, gotPolicies []string
	for _, item := range report.RuleOverhead.Items {
		gotRules = append(gotRules, item.Algorithm)
	}
	for _, item := range report.DetectionLatency.Items {
		gotHooks = append(gotHooks, item.Hook)
	}
	for _, item := range report.AgentOverhead.Items {
		gotAgents = append(gotAgents, item.AgentID)
	}
	for _, item := range report.PolicyPerformance.Items {
		gotPolicies = append(gotPolicies, item.PolicyID)
	}
	for dataset, names := range map[string][2][]string{
		"rule overhead": {gotRules, rules}, "detection latency": {gotHooks, hooks},
		"agent overhead": {gotAgents, agents}, "policy performance": {gotPolicies, policies},
	} {
		got, want := names[0], names[1]
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %s %v, want %v", name, dataset, got, want)
		}
	}
	show := func(cpu *float64) string {
		if cpu == nil {
			return "none"
		}
		return fmt.Sprint(*cpu)
	}
	if show(report.MaxAgentCPUOverheadPCT) != show(wantMax) {
		t.Errorf("%s: maximum agent CPU %s, want %s", name, show(report.MaxAgentCPUOverheadPCT), show(wantMax))
	}
}

// TestClickHouseObservabilityWindowsAreHalfOpen checks the window [from, to)
// against samples at .200 and 1.200 seconds. A bound finer than a millisecond
// keeps its fraction, so a sample is in the window when from <= its time < to,
// in every dataset and the maximum CPU: events at the microsecond they keep,
// rule overhead at the millisecond its buckets keep.
func TestClickHouseObservabilityWindowsAreHalfOpen(t *testing.T) {
	tel := clickHouseTelemetry(t)
	app := tel.seedEarlyAndLate(t)
	at := func(offset time.Duration) time.Time { return telemetryEpoch.Add(offset) }
	for _, tc := range []struct {
		name     string
		from, to time.Time
		want     []string
	}{
		{"fractional bounds keep their fraction", at(500 * time.Millisecond), at(1500 * time.Millisecond), []string{"late"}},
		{"a start inside the millisecond excludes it", at(200*time.Millisecond + 500*time.Microsecond), at(300 * time.Millisecond), nil},
		{"an end inside the millisecond includes it", at(100 * time.Millisecond), at(200*time.Millisecond + 500*time.Microsecond), []string{"early"}},
		{"a window shorter than a millisecond holds the millisecond it starts on", at(200 * time.Millisecond), at(200*time.Millisecond + 500*time.Microsecond), []string{"early"}},
		{"a window inside a millisecond holds nothing", at(200*time.Millisecond + 100*time.Microsecond), at(200*time.Millisecond + 200*time.Microsecond), nil},
		{"a sample before a start just after it", at(1200*time.Millisecond + 200*time.Microsecond), at(2 * time.Second), nil},
		{"a sample before an end just after it", at(time.Second), at(1200*time.Millisecond + 200*time.Microsecond), []string{"late"}},
		{"the end is exclusive to the millisecond", at(0), at(200 * time.Millisecond), nil},
		{"both samples", at(0), at(2 * time.Second), []string{"early", "late"}},
	} {
		requireSamples(t, tc.name, tel.report(t, control.ObservabilityQuery{Scope: tenancy.Only(app), From: tc.from, To: tc.to}), tc.want...)
	}
}

// TestClickHouseObservabilityWindowsBeforeTheEpoch places every dataset's
// sample half a millisecond before the Unix epoch, which is the millisecond
// before it, and reads it with windows ending and starting at the epoch.
func TestClickHouseObservabilityWindowsBeforeTheEpoch(t *testing.T) {
	tel := clickHouseTelemetry(t)
	app, env := control.NewID("app"), control.NewID("env")
	epoch := time.Unix(0, 0).UTC()
	at := epoch.Add(-500 * time.Microsecond)
	tel.event(t, control.SecurityEvent{Type: "performance", ApplicationID: app, EnvironmentID: env, AgentID: "agt_early", PolicyID: "pol_early", PolicyVersion: 1, OccurredAt: storetest.EventTime(at), Attributes: map[string]any{"cpu_overhead_pct": 1.0}})
	tel.event(t, control.SecurityEvent{Type: "attack", ApplicationID: app, EnvironmentID: env, Hook: "early", OccurredAt: storetest.EventTime(at), Attributes: map[string]any{"latency_us": 10}})
	if err := tel.Record([]control.RuleOverheadSample{{BucketStart: at, ApplicationID: app, EnvironmentID: env, RuleID: "early_rule", Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000}}); err != nil {
		t.Fatalf("record rule overhead: %v", err)
	}
	requireSamples(t, "a window ending at the epoch", tel.report(t, control.ObservabilityQuery{Scope: tenancy.Only(app), From: epoch.Add(-time.Second), To: epoch}), "early")
	requireSamples(t, "a window starting at the epoch", tel.report(t, control.ObservabilityQuery{Scope: tenancy.Only(app), From: epoch, To: epoch.Add(time.Second)}))
}

// TestClickHouseDetectionLatencyQuantiles pins the quantiles on the samples
// that expose a difference of method: two samples, tied samples (whose
// interpolation must not lose a unit to rounding) and latencies beyond 32 bits,
// which are reported as they are. The expected values are what ClickHouse's
// quantile answers.
func TestClickHouseDetectionLatencyQuantiles(t *testing.T) {
	tel := clickHouseTelemetry(t)
	app, env := control.NewID("app"), control.NewID("env")
	samples := map[string][]int{
		"pair":       {200, 100},
		"tied pair":  {9, 9},
		"ties":       {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7},
		"tied mixed": {20, 10, 10, 20, 10},
		"large":      {3_000_000_000},
		"large pair": {3_000_000_000, 4_000_000_000},
	}
	for hook, latencies := range samples {
		for i, latency := range latencies {
			tel.event(t, control.SecurityEvent{Type: "attack", ApplicationID: app, EnvironmentID: env, Hook: hook, OccurredAt: storetest.EventTime(telemetryEpoch.Add(time.Duration(i) * time.Millisecond)), Attributes: map[string]any{"latency_us": latency}})
		}
	}
	report := tel.report(t, control.ObservabilityQuery{Scope: tenancy.Only(app), From: telemetryEpoch.Add(-time.Hour), To: telemetryEpoch.Add(time.Hour)})
	got := map[string]control.HookLatency{}
	for _, item := range report.DetectionLatency.Items {
		got[item.Hook] = item
	}
	for hook, want := range map[string]control.HookLatency{
		"pair":       {Hook: "pair", Samples: 2, AverageLatencyUS: 150, P50LatencyUS: 150, P95LatencyUS: 195, MaxLatencyUS: 200},
		"tied pair":  {Hook: "tied pair", Samples: 2, AverageLatencyUS: 9, P50LatencyUS: 9, P95LatencyUS: 9, MaxLatencyUS: 9},
		"ties":       {Hook: "ties", Samples: 20, AverageLatencyUS: 7, P50LatencyUS: 7, P95LatencyUS: 7, MaxLatencyUS: 7},
		"tied mixed": {Hook: "tied mixed", Samples: 5, AverageLatencyUS: 14, P50LatencyUS: 10, P95LatencyUS: 20, MaxLatencyUS: 20},
		"large":      {Hook: "large", Samples: 1, AverageLatencyUS: 3e9, P50LatencyUS: 3_000_000_000, P95LatencyUS: 3_000_000_000, MaxLatencyUS: 3_000_000_000},
		"large pair": {Hook: "large pair", Samples: 2, AverageLatencyUS: 3.5e9, P50LatencyUS: 3_500_000_000, P95LatencyUS: 3_950_000_000, MaxLatencyUS: 4_000_000_000},
	} {
		if got[hook] != want {
			t.Errorf("%s:\nwant %+v\ngot  %+v", hook, want, got[hook])
		}
	}
}

// TestClickHouseRuleOverheadRowsAreOrderedCompletely records 101 versions of
// one policy's rule with identical timings: the 100-row limit must keep the
// same rows, the lowest versions, every time.
func TestClickHouseRuleOverheadRowsAreOrderedCompletely(t *testing.T) {
	tel := clickHouseTelemetry(t)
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
		items := tel.report(t, control.ObservabilityQuery{Scope: tenancy.Only(app), From: telemetryEpoch.Add(-time.Hour), To: telemetryEpoch.Add(time.Hour)}).RuleOverhead.Items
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

// clickHouseTelemetry is the analytics store on a scratch database of its own,
// as the observability tests drive it.
func clickHouseTelemetry(t *testing.T) telemetry {
	t.Helper()
	_, db := openAnalyticsDB(t)
	analytics := NewAnalytics(db, time.Now)
	months := newProjectedMonths(analytics)
	return telemetry{
		Ingest: func(event control.SecurityEvent) error { return months.add(context.Background(), event) },
		Record: func(samples []control.RuleOverheadSample) error {
			return analytics.RecordRuleOverheads(context.Background(), samples)
		},
		Report: func(query control.ObservabilityQuery) (control.ObservabilityReport, error) {
			return analytics.Observability(context.Background(), query)
		},
	}
}
