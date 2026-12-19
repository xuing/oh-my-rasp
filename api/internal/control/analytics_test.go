package control_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func at(value string) *time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return &parsed
}

func fieldOf(t *testing.T, err error) control.FieldError {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) || len(validation.Fields) != 1 {
		t.Fatalf("expected one field error, got %v", err)
	}
	return validation.Fields[0]
}

func TestOverviewWindowDefaultsToTheLastDayByHour(t *testing.T) {
	now := time.Date(2026, 3, 10, 10, 30, 0, 0, time.UTC)
	window, err := control.ResolveOverviewWindow(nil, nil, "", now)
	if err != nil {
		t.Fatal(err)
	}
	want := control.AnalyticsWindow{
		From:   time.Date(2026, 3, 9, 10, 0, 0, 0, time.UTC),
		To:     time.Date(2026, 3, 10, 11, 0, 0, 0, time.UTC),
		Bucket: control.BucketHour,
	}
	if window != want {
		t.Fatalf("want %+v, got %+v", want, window)
	}
	if got := window.Previous(); got.From != want.From.Add(-25*time.Hour) || got.To != want.From {
		t.Fatalf("the previous window has the same length and ends where this one starts: %+v", got)
	}
}

func TestOverviewWindowEndsAlignToTheBucketInUTC(t *testing.T) {
	// Instants given in another zone are read as the instants they are.
	for _, tc := range []struct {
		name       string
		from, to   string
		bucket     control.TimeBucket
		wantFrom   string
		wantTo     string
		wantCounts int
	}{
		{"hour floors from and ceils to", "2026-03-10T10:59:59Z", "2026-03-10T12:00:01Z", control.BucketHour, "2026-03-10T10:00:00Z", "2026-03-10T13:00:00Z", 3},
		{"aligned ends stay", "2026-03-10T10:00:00Z", "2026-03-10T12:00:00Z", control.BucketHour, "2026-03-10T10:00:00Z", "2026-03-10T12:00:00Z", 2},
		{"day buckets start at midnight UTC", "2026-03-10T08:00:00+09:00", "2026-03-12T00:00:01Z", control.BucketDay, "2026-03-09T00:00:00Z", "2026-03-13T00:00:00Z", 4},
		{"a zone offset is converted before flooring", "2026-03-10T00:30:00+01:00", "2026-03-10T03:00:00Z", control.BucketHour, "2026-03-09T23:00:00Z", "2026-03-10T03:00:00Z", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			window, err := control.ResolveOverviewWindow(at(tc.from), at(tc.to), tc.bucket, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if !window.From.Equal(*at(tc.wantFrom)) || !window.To.Equal(*at(tc.wantTo)) || window.Buckets() != tc.wantCounts {
				t.Fatalf("want %s to %s (%d buckets), got %+v", tc.wantFrom, tc.wantTo, tc.wantCounts, window)
			}
			if window.From.Location() != time.UTC {
				t.Fatalf("a window is in UTC, got %v", window.From.Location())
			}
		})
	}
}

func TestOverviewWindowHalfOpen(t *testing.T) {
	window, err := control.ResolveOverviewWindow(at("2026-03-10T10:00:00Z"), at("2026-03-10T12:00:00Z"), control.BucketHour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !window.Contains(*at("2026-03-10T10:00:00Z")) || !window.Contains(*at("2026-03-10T11:59:59Z")) || window.Contains(*at("2026-03-10T12:00:00Z")) || window.Contains(*at("2026-03-10T09:59:59Z")) {
		t.Fatalf("a window holds [from, to): %+v", window)
	}
}

func TestOverviewWindowRefusesTooManyBucketsAndBadRanges(t *testing.T) {
	now := time.Date(2026, 3, 10, 10, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		from, to *time.Time
		bucket   control.TimeBucket
		path     string
		code     string
	}{
		{"745 hours", at("2026-02-06T23:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketHour, "/from", control.FieldOutOfRange},
		{"367 days", at("2025-03-08T00:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketDay, "/from", control.FieldOutOfRange},
		{"ceiling counts as a bucket", at("2026-02-06T23:30:00Z"), at("2026-03-10T00:00:00Z"), control.BucketHour, "/from", control.FieldOutOfRange},
		{"to equals from", at("2026-03-10T10:00:00Z"), at("2026-03-10T10:00:00Z"), control.BucketHour, "/to", control.FieldOutOfRange},
		{"to before from", at("2026-03-10T10:00:00Z"), at("2026-03-10T09:00:00Z"), control.BucketHour, "/to", control.FieldOutOfRange},
		{"unknown bucket", nil, nil, "week", "/bucket", control.FieldInvalidFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := control.ResolveOverviewWindow(tc.from, tc.to, tc.bucket, now)
			if field := fieldOf(t, err); field.Path != tc.path || field.Code != tc.code {
				t.Fatalf("want %s %s, got %+v", tc.path, tc.code, field)
			}
		})
	}
	// The limits themselves are served.
	if _, err := control.ResolveOverviewWindow(at("2026-02-07T00:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketHour, now); err != nil {
		t.Fatalf("744 hourly buckets: %v", err)
	}
	if _, err := control.ResolveOverviewWindow(at("2025-03-09T00:00:00Z"), at("2026-03-10T00:00:00Z"), control.BucketDay, now); err != nil {
		t.Fatalf("366 daily buckets: %v", err)
	}
}

func TestObservabilityWindowIsNotAligned(t *testing.T) {
	now := time.Date(2026, 3, 10, 10, 30, 15, 0, time.UTC)
	window, err := control.ResolveObservabilityWindow(nil, nil, now)
	if err != nil || !window.To.Equal(now) || !window.From.Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("default window: %+v %v", window, err)
	}
	if _, err := control.ResolveObservabilityWindow(at("2026-03-10T10:00:00Z"), at("2026-03-10T10:00:00Z"), now); fieldOf(t, err).Path != "/to" {
		t.Fatalf("an empty range is refused: %v", err)
	}
}

func TestSeverityAndActionClassesCountWhatTheyDoNotKnowAsUnknown(t *testing.T) {
	var severities control.SeverityCounts
	for _, severity := range []string{"critical", " HIGH ", "medium", "low", "info", "", "catastrophic"} {
		severities.Add(severity, 1)
	}
	if want := (control.SeverityCounts{Critical: 1, High: 1, Medium: 1, Low: 1, Info: 1, Unknown: 2}); severities != want {
		t.Fatalf("want %+v, got %+v", want, severities)
	}
	var attacks control.AttackCounts
	for _, action := range []string{"block", "BLOCKED", "log", "logged", "", "ignore", "teleport"} {
		attacks.Add(action, 1)
	}
	if want := (control.AttackCounts{Total: 7, Blocked: 2, Logged: 2, Unknown: 3}); attacks != want {
		t.Fatalf("want %+v, got %+v", want, attacks)
	}
}

func TestNormalizeEventSeverityFoldsHistoricalSpellings(t *testing.T) {
	for severity, want := range map[string]string{
		"critical": "critical", "fatal": "critical", " FATAL\t": "critical",
		"high": "high", "error": "high", "Error": "high",
		"medium": "medium", "warning": "medium", "warn": "medium",
		"low": "low", "notice": "low",
		"info": "info", "debug": "info",
		"unknown": "unknown", "": "unknown", "catastrophic": "unknown",
	} {
		if got := control.NormalizeEventSeverity(severity); got != want {
			t.Errorf("%q: want %s, got %s", severity, want, got)
		}
	}
	var counts control.SeverityCounts
	for _, severity := range []string{"fatal", "error", "warning", "warn", "notice", "debug", "bogus"} {
		counts.Add(severity, 1)
	}
	if want := (control.SeverityCounts{Critical: 1, High: 1, Medium: 2, Low: 1, Info: 1, Unknown: 1}); counts != want {
		t.Fatalf("want %+v, got %+v", want, counts)
	}
}

func TestOverviewTallyRanksTopTenAndBreaksTiesByKey(t *testing.T) {
	window := control.AnalyticsWindow{From: *at("2026-03-10T00:00:00Z"), To: *at("2026-03-10T02:00:00Z"), Bucket: control.BucketHour}
	tally := control.NewOverviewTally(window)
	for i := range 12 {
		tally.AddHook(string(rune('a'+i)), 1)
	}
	tally.AddHook(" SQL ", 5)
	tally.AddHook("sql", 2)
	tally.AddHook("", 9)
	overview := tally.Overview()
	if len(overview.AttacksByHook) != 10 || overview.AttacksByHook[0] != (control.KeyCount{Key: "sql", Count: 7}) || overview.AttacksByHook[1].Key != "a" || overview.AttacksByHook[9].Key != "i" {
		t.Fatalf("top ten, merged by case and padding, ties by key: %+v", overview.AttacksByHook)
	}
	if overview.AttacksByAlgorithm == nil || overview.AttackTrend == nil || len(overview.AttackTrend) != 2 {
		t.Fatalf("rankings are never nil and the trend is zero-filled: %+v", overview)
	}
	// Attacks outside the window and its predecessor are ignored.
	tally.AddAttack(*at("2026-03-09T21:59:59Z"), "block", 1)
	tally.AddAttack(*at("2026-03-10T02:00:00Z"), "block", 1)
	if got := tally.Overview(); got.Attacks.Total != 0 || got.PreviousAttacks.Total != 0 {
		t.Fatalf("outside both windows: %+v", got)
	}
}

func TestSummarizeFleetCountsOnlyAgentsThatAreNotIgnored(t *testing.T) {
	refused := true
	agents := []control.Agent{
		{ID: "a", Status: "online", Version: "2.0.0"},
		{ID: "b", Status: "offline", Version: "v1.9.9-rc1"},
		{ID: "c", Status: "online", Version: "dev"},
		{ID: "d", Status: "online", Version: "1.0.0", PolicyID: "pol", PolicyVersion: 2,
			RuntimeState: &control.AgentRuntimeState{InstalledPolicyID: "pol", InstalledPolicyVersion: 1}},
		{ID: "e", Status: "online", Version: "2.0.0", PolicyID: "pol", PolicyVersion: 2,
			RuntimeState: &control.AgentRuntimeState{InstalledPolicyID: "pol", InstalledPolicyVersion: 2}},
		{ID: "f", Status: "online", Version: "2.0.0", RuntimeState: &control.AgentRuntimeState{ControlWriteRefused: &refused}},
		{ID: "g", Status: "online", Version: "0.1.0", IgnoredAt: time.Now()},
	}
	got := control.SummarizeFleet(agents, "2.0.0")
	if want := (control.FleetHealth{Total: 6, Online: 5, Offline: 1, Outdated: 2, Drift: 2}); got != want {
		t.Fatalf("want %+v, got %+v", want, got)
	}
	if got := control.SummarizeFleet(agents, "not a version"); got.Outdated != 0 {
		t.Fatalf("without a usable minimum nothing is outdated: %+v", got)
	}
}

func newObservabilityStore(t *testing.T) (*control.MemoryStore, string, string, string) {
	t.Helper()
	store := control.NewMemoryStore(func() time.Time { return time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC) })
	ctx := context.Background()
	app, err := store.CreateApplication(ctx, "usr_admin", control.Application{Name: "Observed"})
	if err != nil {
		t.Fatal(err)
	}
	prod, err := store.CreateEnvironment(ctx, "usr_admin", app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	staging, err := store.CreateEnvironment(ctx, "usr_admin", app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	return store, app.ID, prod.ID, staging.ID
}

func TestMemoryObservabilityKeysRuleOverheadByAlgorithm(t *testing.T) {
	store, appID, prodID, stagingID := newObservabilityStore(t)
	ctx := context.Background()
	policy, err := store.CreatePolicy(ctx, "usr_admin", control.PolicySet{ApplicationID: appID, Name: "Strict"})
	if err != nil {
		t.Fatal(err)
	}
	minute := time.Date(2026, 3, 10, 11, 0, 0, 0, time.UTC)
	sample := func(env string, at time.Time, rule, hook, policyID string, executions, totalNS, maxNS uint64) control.RuleOverheadSample {
		return control.RuleOverheadSample{BucketStart: at, ApplicationID: appID, EnvironmentID: env, PolicyID: policyID, PolicyVersion: 1, RuleID: rule, Hook: hook, Executions: executions, Blocked: 1, TotalNS: totalNS, MaxNS: maxNS}
	}
	if err := store.RecordRuleOverhead(ctx, []control.RuleOverheadSample{
		sample(prodID, minute, "sql_userinput", "sql", "", 100, 200_000, 5_000),
		sample(prodID, minute.Add(time.Minute), "sql_userinput", "sql", "", 100, 400_000, 9_000),
		sample(prodID, minute, "cmd_userinput", "command", policy.ID, 10, 100_000, 50_000),
		sample(stagingID, minute, "sql_userinput", "sql", "", 1, 1_000_000, 1_000_000),
		sample(prodID, minute.Add(-24*time.Hour), "old_rule", "sql", "", 1, 1, 1),
	}); err != nil {
		t.Fatal(err)
	}
	window := control.ObservabilityQuery{ApplicationID: appID, EnvironmentID: prodID, From: minute.Add(-time.Hour), To: minute.Add(time.Hour)}
	report, err := store.Observability(ctx, window)
	if err != nil {
		t.Fatal(err)
	}
	want := []control.RuleOverhead{
		{Hook: "command", Algorithm: "cmd_userinput", PolicyID: policy.ID, PolicyName: "Strict", PolicyVersion: 1, Executions: 10, Blocked: 1, AverageLatencyUS: 10, MaxLatencyUS: 50},
		{Hook: "sql", Algorithm: "sql_userinput", PolicyVersion: 1, Executions: 200, Blocked: 2, AverageLatencyUS: 3, MaxLatencyUS: 9},
	}
	if !report.RuleOverhead.Available || !reflect.DeepEqual(report.RuleOverhead.Items, want) {
		t.Fatalf("rule overhead by algorithm, policy only where attributed:\nwant %+v\ngot  %+v", want, report.RuleOverhead)
	}
	// Staging was excluded by the environment filter, the old sample by the window.
	all := window
	all.EnvironmentID = ""
	report, _ = store.Observability(ctx, all)
	if items := report.RuleOverhead.Items; len(items) != 2 || items[1].Executions != 201 || items[1].MaxLatencyUS != 1000 {
		t.Fatalf("without the environment filter staging counts too: %+v", items)
	}
	open := control.ObservabilityQuery{ApplicationID: appID}
	if report, _ = store.Observability(ctx, open); len(report.RuleOverhead.Items) != 3 {
		t.Fatalf("an open range counts every sample: %+v", report.RuleOverhead.Items)
	}
}

func TestMemoryObservabilityDatasetsAreAvailableEvenWhenEmpty(t *testing.T) {
	store, appID, prodID, stagingID := newObservabilityStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 10, 11, 0, 0, 0, time.UTC)
	ingest := func(env, eventType, hook string, attributes map[string]any) {
		t.Helper()
		if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: eventType, ApplicationID: appID, EnvironmentID: env, AgentID: "agt_1", PolicyID: "pol_1", PolicyVersion: 2, Hook: hook, Severity: "low", Message: "m", Attributes: attributes, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	for _, latency := range []int{100, 200, 300, 400} {
		ingest(prodID, "attack", "sql", map[string]any{"latency_us": latency})
	}
	ingest(prodID, "attack", "sql", map[string]any{"action": "block"}) // no latency: not a sample
	ingest(stagingID, "attack", "sql", map[string]any{"latency_us": 99_000})
	ingest(prodID, "performance", "", map[string]any{"cpu_overhead_pct": 2.0, "memory_overhead_bytes": 1000, "hook_latency_p95_us": 70, "rule_eval_p95_us": 30})

	report, err := store.Observability(ctx, control.ObservabilityQuery{ApplicationID: appID, EnvironmentID: prodID, From: at.Add(-time.Hour), To: at.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	latency := report.DetectionLatency
	if !latency.Available || len(latency.Items) != 1 || latency.Items[0].Hook != "sql" || latency.Items[0].Samples != 4 || latency.Items[0].MaxLatencyUS != 400 || latency.Items[0].AverageLatencyUS != 250 {
		t.Fatalf("detection latency from events that carry latency_us, in this environment only: %+v", latency)
	}
	if items := report.AgentOverhead.Items; !report.AgentOverhead.Available || len(items) != 1 || items[0].AgentID != "agt_1" || items[0].HookLatencyP95US != 70 || items[0].RuleEvalP95US != 30 {
		t.Fatalf("agent overhead: %+v", report.AgentOverhead)
	}
	if items := report.PolicyPerformance.Items; len(items) != 1 || items[0].PolicyID != "pol_1" || items[0].PolicyVersion != 2 {
		t.Fatalf("policy performance: %+v", report.PolicyPerformance)
	}
	if report.MaxAgentCPUOverheadPCT == nil || *report.MaxAgentCPUOverheadPCT != 2 {
		t.Fatalf("max agent cpu: %v", report.MaxAgentCPUOverheadPCT)
	}

	// A window with no samples is available and empty: zero samples, not a missing source.
	empty, err := store.Observability(ctx, control.ObservabilityQuery{ApplicationID: appID, From: at.Add(time.Hour), To: at.Add(2 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for name, available := range map[string]bool{"rule_overhead": empty.RuleOverhead.Available, "detection_latency": empty.DetectionLatency.Available, "agent_overhead": empty.AgentOverhead.Available, "policy_performance": empty.PolicyPerformance.Available} {
		if !available {
			t.Errorf("%s: an empty window is not an unavailable dataset", name)
		}
	}
	if empty.RuleOverhead.Items == nil || empty.DetectionLatency.Items == nil || empty.AgentOverhead.Items == nil || empty.PolicyPerformance.Items == nil {
		t.Fatalf("items are never nil: %+v", empty)
	}
}

func TestMemoryObservabilityFollowsScope(t *testing.T) {
	store, appID, prodID, _ := newObservabilityStore(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 10, 11, 0, 0, 0, time.UTC)
	if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: appID, EnvironmentID: prodID, Hook: "sql", Severity: "low", Message: "m", Attributes: map[string]any{"latency_us": 5}, OccurredAt: at}); err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string][]string{"own": {appID}, "other": {"app_other"}, "none": {}} {
		report, err := store.Observability(ctx, control.ObservabilityQuery{Scope: want})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(report.DetectionLatency.Items); (scope == "own") != (got == 1) {
			t.Errorf("scope %s: %d hooks", scope, got)
		}
	}
}
