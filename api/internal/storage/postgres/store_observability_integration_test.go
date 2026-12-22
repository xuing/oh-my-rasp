package postgres

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// observed is an application whose agents report events and rule timings, all
// after telemetryEpoch.
type observed struct {
	store *Store
	admin storetest.Actor
	eventFixture
}

var telemetryEpoch = time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)

func newObserved(t *testing.T, store *Store, admin storetest.Actor) observed {
	t.Helper()
	return observed{store: store, admin: admin, eventFixture: newEventFixture(t, store, admin)}
}

func openObserved(t *testing.T) observed {
	t.Helper()
	store, admin := openStore(t)
	return newObserved(t, store, admin)
}

// report stores an event of the application that occurred offset after
// telemetryEpoch, and returns its id.
func (o observed) report(t *testing.T, offset time.Duration, event control.SecurityEvent) string {
	t.Helper()
	event.ApplicationID, event.Message, event.Severity, event.OccurredAt = o.app.ID, "m", "low", storetest.EventTime(telemetryEpoch.Add(offset))
	if event.EnvironmentID == "" {
		event.EnvironmentID = o.env.ID
	}
	stored, err := o.store.IngestEvent(o.asAgent(t, o.store), event)
	if err != nil {
		t.Fatalf("ingest %s: %v", event.Type, err)
	}
	return stored.ID
}

// attack reports an attack that took latency microseconds to detect.
func (o observed) attack(t *testing.T, offset time.Duration, hook string, latency any) string {
	t.Helper()
	return o.report(t, offset, control.SecurityEvent{Type: "attack", Hook: hook, Attributes: map[string]any{"latency_us": latency}})
}

func (o observed) performance(t *testing.T, offset time.Duration, agentID, policyID string, attributes map[string]any) string {
	t.Helper()
	return o.report(t, offset, control.SecurityEvent{Type: "performance", AgentID: agentID, PolicyID: policyID, PolicyVersion: 1, Attributes: attributes})
}

// record reports rule timings of the application, in the minute of
// telemetryEpoch where a sample names none.
func (o observed) record(t *testing.T, samples ...control.RuleOverheadSample) {
	t.Helper()
	for i := range samples {
		samples[i].ApplicationID = o.app.ID
		if samples[i].EnvironmentID == "" {
			samples[i].EnvironmentID = o.env.ID
		}
		if samples[i].BucketStart.IsZero() {
			samples[i].BucketStart = telemetryEpoch
		}
	}
	if err := o.store.RecordRuleOverhead(o.asAgent(t, o.store), samples); err != nil {
		t.Fatalf("record rule overhead: %v", err)
	}
}

// observe is what a caller of the scope reads.
func (o observed) observe(t *testing.T, scope tenancy.Scope, query control.ObservabilityQuery) control.ObservabilityReport {
	t.Helper()
	report, err := o.store.Observability(tenancy.WithScope(t.Context(), scope), query)
	if err != nil {
		t.Fatalf("observability: %v", err)
	}
	return report
}

func (o observed) own(t *testing.T) control.ObservabilityReport {
	t.Helper()
	return o.observe(t, tenancy.Only(o.app.ID), control.ObservabilityQuery{})
}

func requireDataset[T any](t *testing.T, name string, got, want []T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\nwant %+v\ngot  %+v", name, want, got)
	}
}

// Every dataset is computed from what agents reported, most costly first, and
// only from what the caller may see: the second application's numbers are
// conspicuous.
func TestObservabilityReportsWhatAgentsMeasured(t *testing.T) {
	a := openObserved(t)
	b := newObserved(t, a.store, a.admin)
	for i, latency := range []int{300, 100, 400, 200} {
		a.attack(t, time.Duration(i)*time.Second, "sql", latency)
	}
	for i, latency := range []int{9, 1, 5} {
		a.attack(t, time.Duration(i)*time.Second, "command", latency)
	}
	a.attack(t, 0, "", 731)                                            // no hook, and still a sample
	a.report(t, 0, control.SecurityEvent{Type: "attack", Hook: "sql"}) // no latency, so not a sample
	b.attack(t, 0, "sql", 90_000)                                      // another application's
	cost := func(cpu float64, memory, hookP95, ruleP95 int) map[string]any {
		return map[string]any{"cpu_overhead_pct": cpu, "memory_overhead_bytes": memory, "hook_latency_p95_us": hookP95, "rule_eval_p95_us": ruleP95}
	}
	a.performance(t, 0, "agt_a", "pol_a", cost(2, 1000, 70, 30))
	a.performance(t, time.Second, "agt_a", "pol_a", cost(4, 3000, 90, 40))
	b.performance(t, 0, "agt_b", "pol_b", cost(99, 5000, 500, 400))
	a.record(t,
		control.RuleOverheadSample{RuleID: "sql_userinput", Hook: "sql", Executions: 100, Blocked: 1, TotalNS: 200_000, MaxNS: 5_000},
		control.RuleOverheadSample{RuleID: "sql_userinput", Hook: "sql", Executions: 100, Blocked: 1, TotalNS: 400_000, MaxNS: 9_000})
	b.record(t, control.RuleOverheadSample{RuleID: "b_rule", Hook: "sql", Executions: 1, TotalNS: 8_000_000, MaxNS: 8_000_000})

	window := control.ObservabilityQuery{From: telemetryEpoch.Add(-time.Hour), To: telemetryEpoch.Add(time.Hour)}
	own := a.observe(t, tenancy.Only(a.app.ID), window)
	requireDataset(t, "rule overhead", own.RuleOverhead, []control.RuleOverhead{{Hook: "sql", Algorithm: "sql_userinput", Executions: 200, Blocked: 2, AverageLatencyUS: 3, MaxLatencyUS: 9}})
	// 385 is the 95th percentile of 100..400 interpolated between 300 and 400;
	// 8 is that of 1, 5, 9 truncated from 8.6.
	requireDataset(t, "detection latency", own.DetectionLatency, []control.HookLatency{
		{Hook: "", Samples: 1, AverageLatencyUS: 731, P50LatencyUS: 731, P95LatencyUS: 731, MaxLatencyUS: 731},
		{Hook: "sql", Samples: 4, AverageLatencyUS: 250, P50LatencyUS: 250, P95LatencyUS: 385, MaxLatencyUS: 400},
		{Hook: "command", Samples: 3, AverageLatencyUS: 5, P50LatencyUS: 5, P95LatencyUS: 8, MaxLatencyUS: 9},
	})
	requireDataset(t, "agent overhead", own.AgentOverhead, []control.AgentOverhead{{AgentID: "agt_a", Samples: 2, CPUOverheadPCT: 3, MemoryOverheadBytes: 2000, HookLatencyP95US: 90, RuleEvalP95US: 40}})
	requireDataset(t, "policy performance", own.PolicyPerformance, []control.PolicyPerformance{{PolicyID: "pol_a", PolicyVersion: 1, Samples: 2, CPUOverheadPCT: 3, HookLatencyP95US: 90, RuleEvalP95US: 40}})
	if own.MaxAgentCPUOverheadPCT == nil || *own.MaxAgentCPUOverheadPCT != 3 {
		t.Errorf("the highest CPU overhead covers the caller's agents alone: %v", own.MaxAgentCPUOverheadPCT)
	}

	both := a.observe(t, tenancy.Only(a.app.ID, b.app.ID), window)
	if both.MaxAgentCPUOverheadPCT == nil || *both.MaxAgentCPUOverheadPCT != 99 || len(both.AgentOverhead) != 2 || both.AgentOverhead[0].AgentID != "agt_b" ||
		len(both.RuleOverhead) != 2 || len(both.PolicyPerformance) != 2 || len(both.DetectionLatency) != 3 ||
		both.DetectionLatency[0].Hook != "sql" || both.DetectionLatency[0].Samples != 5 {
		t.Errorf("both applications in scope: %+v", both)
	}

	nothing := control.ObservabilityReport{RuleOverhead: []control.RuleOverhead{}, DetectionLatency: []control.HookLatency{}, AgentOverhead: []control.AgentOverhead{}, PolicyPerformance: []control.PolicyPerformance{}}
	for _, scope := range []tenancy.Scope{tenancy.Only(), tenancy.Only("app_elsewhere")} {
		if hidden := a.observe(t, scope, window); !reflect.DeepEqual(hidden, nothing) {
			t.Errorf("a caller of %+v sees %+v", scope, hidden)
		}
	}
}

// requireSamples checks that every dataset holds exactly the samples named,
// as seedNamed stored them.
func requireSamples(t *testing.T, name string, report control.ObservabilityReport, want ...string) {
	t.Helper()
	got := map[string][]string{"rule overhead": nil, "detection latency": nil, "agent overhead": nil, "policy performance": nil}
	for _, item := range report.RuleOverhead {
		got["rule overhead"] = append(got["rule overhead"], item.Algorithm)
	}
	for _, item := range report.DetectionLatency {
		got["detection latency"] = append(got["detection latency"], item.Hook)
	}
	for _, item := range report.AgentOverhead {
		got["agent overhead"] = append(got["agent overhead"], item.AgentID)
	}
	for _, item := range report.PolicyPerformance {
		got["policy performance"] = append(got["policy performance"], item.PolicyID)
	}
	for dataset, names := range got {
		if slices.Sort(names); !slices.Equal(names, want) {
			t.Errorf("%s: %s holds %v, want %v", name, dataset, names, want)
		}
	}
	if (report.MaxAgentCPUOverheadPCT != nil) != (len(want) > 0) {
		t.Errorf("%s: the highest CPU overhead is %v with samples %v", name, report.MaxAgentCPUOverheadPCT, want)
	}
}

// seedNamed stores one sample of every dataset under one name.
func (o observed) seedNamed(t *testing.T, name string, offset time.Duration, environmentID string) (events []string) {
	t.Helper()
	o.record(t, control.RuleOverheadSample{BucketStart: telemetryEpoch.Add(offset), EnvironmentID: environmentID, RuleID: name, Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000})
	return []string{
		o.report(t, offset, control.SecurityEvent{Type: "attack", EnvironmentID: environmentID, Hook: name, Attributes: map[string]any{"latency_us": 10}}),
		o.report(t, offset, control.SecurityEvent{Type: "performance", EnvironmentID: environmentID, AgentID: name, PolicyID: name, Attributes: map[string]any{"cpu_overhead_pct": 1}}),
	}
}

// A window is half open, [from, to): events by the microsecond they occurred,
// rule timings by the minute they are kept for.
func TestObservabilityWindowsAreHalfOpen(t *testing.T) {
	o := openObserved(t)
	o.seedNamed(t, "early", 0, o.env.ID)
	o.seedNamed(t, "late", time.Minute, o.env.ID)
	for name, tc := range map[string]struct {
		from, to time.Duration
		want     []string
	}{
		"both":                           {0, time.Hour, []string{"early", "late"}},
		"the start is inside":            {time.Minute, time.Hour, []string{"late"}},
		"a start just after a sample":    {time.Minute + time.Microsecond, time.Hour, nil},
		"the end is outside":             {0, time.Minute, []string{"early"}},
		"an end just after a sample":     {0, time.Minute + time.Microsecond, []string{"early", "late"}},
		"a window that ends before them": {-time.Hour, 0, nil},
	} {
		requireSamples(t, name, o.observe(t, tenancy.Only(o.app.ID), control.ObservabilityQuery{From: telemetryEpoch.Add(tc.from), To: telemetryEpoch.Add(tc.to)}), tc.want...)
	}
	// A timing inside a minute is kept for the minute.
	o.record(t, control.RuleOverheadSample{BucketStart: telemetryEpoch.Add(90 * time.Second), RuleID: "late", Hook: "sql", Executions: 1, TotalNS: 1000, MaxNS: 1000})
	if n := countRows(t, o.store, `SELECT count(*) FROM rule_overhead_rollups WHERE application_id = $1`, o.app.ID); n != 2 {
		t.Errorf("expected a row per minute, got %d", n)
	}
}

func TestObservabilityNarrowsToAnEnvironmentAndLeavesPurgedEventsOut(t *testing.T) {
	o := openObserved(t)
	staging, err := o.store.CreateEnvironment(o.admin.In(t.Context()), o.app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	production := o.seedNamed(t, "production", 0, o.env.ID)
	o.seedNamed(t, "staging", 0, staging.ID)
	requireSamples(t, "the application", o.own(t), "production", "staging")
	narrowed := control.ObservabilityQuery{ApplicationID: o.app.ID, EnvironmentID: staging.ID}
	requireSamples(t, "one environment", o.observe(t, tenancy.All(), narrowed), "staging")

	admin := o.admin.In(t.Context())
	if _, err := o.store.DeleteEvents(admin, production); err != nil {
		t.Fatal(err)
	}
	requireSamples(t, "events in the recycle bin still count", o.own(t), "production", "staging")
	if _, err := o.store.PurgeEvents(admin, production); err != nil {
		t.Fatal(err)
	}
	after := o.own(t)
	requireDataset(t, "agents after the purge", after.AgentOverhead, []control.AgentOverhead{{AgentID: "staging", Samples: 1, CPUOverheadPCT: 1}})
	requireDataset(t, "latency after the purge", after.DetectionLatency, []control.HookLatency{{Hook: "staging", Samples: 1, AverageLatencyUS: 10, P50LatencyUS: 10, P95LatencyUS: 10, MaxLatencyUS: 10}})
}

// The percentiles interpolate and truncate, on the samples that would show
// another method: a pair, ties, and latencies beyond 32 bits.
func TestDetectionLatencyPercentiles(t *testing.T) {
	o := openObserved(t)
	for hook, latencies := range map[string][]int{
		"pair":       {200, 100},
		"tied pair":  {9, 9},
		"ties":       slices.Repeat([]int{7}, 20),
		"tied mixed": {20, 10, 10, 20, 10},
		"large pair": {3_000_000_000, 4_000_000_000},
	} {
		for _, latency := range latencies {
			o.attack(t, 0, hook, latency)
		}
	}
	requireDataset(t, "detection latency", o.own(t).DetectionLatency, []control.HookLatency{
		{Hook: "large pair", Samples: 2, AverageLatencyUS: 3.5e9, P50LatencyUS: 3_500_000_000, P95LatencyUS: 3_950_000_000, MaxLatencyUS: 4_000_000_000},
		{Hook: "pair", Samples: 2, AverageLatencyUS: 150, P50LatencyUS: 150, P95LatencyUS: 195, MaxLatencyUS: 200},
		{Hook: "tied mixed", Samples: 5, AverageLatencyUS: 14, P50LatencyUS: 10, P95LatencyUS: 20, MaxLatencyUS: 20},
		{Hook: "tied pair", Samples: 2, AverageLatencyUS: 9, P50LatencyUS: 9, P95LatencyUS: 9, MaxLatencyUS: 9},
		{Hook: "ties", Samples: 20, AverageLatencyUS: 7, P50LatencyUS: 7, P95LatencyUS: 7, MaxLatencyUS: 7},
	})
}

// An agent's attributes hold whatever it sent. The latency SQL reads from them
// is the one control.EventLatency reads, and no value fails the report.
func TestObservabilityIgnoresAttributesThatAreNoMeasure(t *testing.T) {
	o := openObserved(t)
	values := map[string]string{
		"zero": `0`, "whole": `12`, "whole with a fraction part": `12.0`, "exponent": `1.2e1`, "largest": `9007199254740992`,
		"negative": `-1`, "fraction": `1.5`, "too large": `9007199254740994`, "huge": `1e300`, "tiny": `5e-324`,
		"text": `"12"`, "words": `"fast"`, "true": `true`, "null": `null`, "list": `[12]`, "object": `{"us": 12}`,
	}
	want := map[string]int{}
	for name, value := range values {
		var attributes map[string]any
		body := `{` + strings.Join([]string{`"latency_us": %[1]s`, `"cpu_overhead_pct": %[1]s`, `"memory_overhead_bytes": %[1]s`, `"hook_latency_p95_us": %[1]s`, `"rule_eval_p95_us": %[1]s`}, ", ") + `}`
		if err := json.Unmarshal(fmt.Appendf(nil, body, value), &attributes); err != nil {
			t.Fatal(err)
		}
		if latency, ok := control.EventLatency(attributes); ok {
			want[name] = latency
		}
		o.report(t, 0, control.SecurityEvent{Type: "performance", Hook: name, AgentID: name, PolicyID: name, Attributes: attributes})
	}
	if whole := slices.Sorted(maps.Keys(want)); !slices.Equal(whole, []string{"exponent", "largest", "whole", "whole with a fraction part", "zero"}) {
		t.Fatalf("the measures among the values are %v", whole)
	}

	report := o.own(t)
	got := map[string]int{}
	for _, item := range report.DetectionLatency {
		got[item.Hook] = item.MaxLatencyUS
	}
	if !maps.Equal(got, want) {
		t.Errorf("the latencies read in SQL are %v, and control.EventLatency reads %v", got, want)
	}
	agents := map[string]control.AgentOverhead{}
	for _, item := range report.AgentOverhead {
		agents[item.AgentID] = item
	}
	if len(agents) != len(values) || len(report.PolicyPerformance) != len(values) {
		t.Fatalf("every performance event is a sample, got %d agents and %d policies", len(agents), len(report.PolicyPerformance))
	}
	for name, cpu := range map[string]float64{"whole": 12, "fraction": 1.5, "negative": -1, "huge": 1e300, "tiny": 0, "text": 0, "object": 0} {
		if agents[name].CPUOverheadPCT != cpu {
			t.Errorf("%s: CPU overhead %v, want %v", name, agents[name].CPUOverheadPCT, cpu)
		}
	}
	if agents["negative"].MemoryOverheadBytes != -1 || agents["negative"].HookLatencyP95US != 0 || agents["huge"].MemoryOverheadBytes != 0 {
		t.Errorf("memory may shrink and latency may not be negative: %+v, %+v", agents["negative"], agents["huge"])
	}
}

// Rule timings of one minute and rule add up, in one report and across
// reports, and whatever an agent names or counts is recorded.
func TestRuleTimingsAddUp(t *testing.T) {
	o := openObserved(t)
	sample := control.RuleOverheadSample{RuleID: "sql_userinput", Hook: "sql", Executions: 10, Blocked: 1, TotalNS: 10_000, MaxNS: 2_000}
	slower := sample
	slower.MaxNS, slower.TotalNS = 7_000, 30_000
	o.record(t, sample, slower)
	o.record(t, sample)
	want := control.RuleOverhead{Hook: "sql", Algorithm: "sql_userinput", Executions: 30, Blocked: 3, AverageLatencyUS: 50.0 / 30, MaxLatencyUS: 7}
	requireDataset(t, "rule overhead", o.own(t).RuleOverhead, []control.RuleOverhead{want})
	if n := countRows(t, o.store, `SELECT count(*) FROM rule_overhead_rollups WHERE application_id = $1`, o.app.ID); n != 1 {
		t.Errorf("expected one row for the minute, got %d", n)
	}

	const most = 1<<63 - 1
	long := control.RuleOverheadSample{RuleID: strings.Repeat("规", 5000), Hook: "sql", Executions: most, Blocked: most, TotalNS: most, MaxNS: most}
	o.record(t, long, long)
	o.record(t, control.RuleOverheadSample{RuleID: "never_ran", Hook: "sql"})
	requireDataset(t, "rule overhead", o.own(t).RuleOverhead, []control.RuleOverhead{
		want,
		{Hook: "sql", Algorithm: strings.Repeat("规", 200), Executions: most, Blocked: most, AverageLatencyUS: 0.001, MaxLatencyUS: most / 1000},
		{Hook: "sql", Algorithm: "never_ran"},
	})
}

// 101 versions of one policy's rule with the same timings: the limit keeps the
// lowest versions every time.
func TestRuleOverheadRowsAreOrderedCompletely(t *testing.T) {
	o := openObserved(t)
	var samples []control.RuleOverheadSample
	for version := observabilityRows + 1; version >= 1; version-- {
		samples = append(samples, control.RuleOverheadSample{PolicyID: "pol_versions", PolicyVersion: uint32(version), RuleID: "sql_userinput", Hook: "sql", Executions: 10, TotalNS: 10_000, MaxNS: 2_000})
	}
	o.record(t, samples...)
	for range 2 {
		items := o.own(t).RuleOverhead
		if len(items) != observabilityRows {
			t.Fatalf("expected %d rows, got %d", observabilityRows, len(items))
		}
		for i, item := range items {
			if item.PolicyVersion != i+1 {
				t.Fatalf("row %d is version %d: ties break by version, ascending", i, item.PolicyVersion)
			}
		}
	}
}

// A policy is named only where the caller may see it. An agent chooses the
// policy id it reports with its telemetry, so an application can report
// another application's.
func TestRuleOverheadNamesOnlyVisiblePolicies(t *testing.T) {
	a := openObserved(t)
	b := newObserved(t, a.store, a.admin)
	names := map[string]string{"": "", "pol_unknown": ""}
	newPolicy := func(applicationID, name string) string {
		policy, err := a.store.CreatePolicy(a.admin.In(t.Context()), control.PolicyDraft{ApplicationID: applicationID, Name: name + " " + control.NewID("pol")})
		if err != nil {
			t.Fatalf("create policy: %v", err)
		}
		names[policy.ID] = policy.Name
		return policy.ID
	}
	newPolicy(a.app.ID, "own")
	newPolicy("", "shared")
	foreign := newPolicy(b.app.ID, "foreign")
	for id := range names {
		a.record(t, control.RuleOverheadSample{PolicyID: id, PolicyVersion: 1, RuleID: "rule", Hook: "sql", Executions: 1})
	}
	named := func(scope tenancy.Scope) map[string]string {
		got := map[string]string{}
		for _, item := range a.observe(t, scope, control.ObservabilityQuery{ApplicationID: a.app.ID}).RuleOverhead {
			got[item.PolicyID] = item.PolicyName
		}
		return got
	}
	if got := named(tenancy.All()); !maps.Equal(got, names) {
		t.Errorf("an installation-wide caller: want %v, got %v", names, got)
	}
	names[foreign] = ""
	if got := named(tenancy.Only(a.app.ID)); !maps.Equal(got, names) {
		t.Errorf("an application-scoped caller: want %v, got %v", names, got)
	}
}
