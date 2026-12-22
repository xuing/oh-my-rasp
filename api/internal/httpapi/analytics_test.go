package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

var analyticsNow = time.Date(2026, 3, 10, 10, 30, 0, 0, time.UTC)

// analyticsClient serves the API on a store and a clock fixed at analyticsNow.
func analyticsClient(t *testing.T, store control.Store) *testClient {
	t.Helper()
	server := NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)))
	server.now = func() time.Time { return analyticsNow }
	return newTestClientWithServer(t, server)
}

func newAnalyticsClient(t *testing.T) *testClient {
	return analyticsClient(t, testStore(t, func() time.Time { return analyticsNow }))
}

// ingestEvent stores the event as an agent of its application reports it.
func (c *testClient) ingestEvent(t *testing.T, event control.SecurityEvent) string {
	t.Helper()
	if event.Message == "" {
		event.Message = "m"
	}
	stored, err := c.store.IngestEvent(c.agentOf(t, event.ApplicationID), event)
	if err != nil {
		t.Fatal(err)
	}
	return stored.ID
}

func (c *testClient) get(t *testing.T, path, token string) map[string]any {
	t.Helper()
	return c.request(t, http.MethodGet, path, token, nil)
}

func asMap(t *testing.T, value any) map[string]any {
	t.Helper()
	typed, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected an object, got %#v", value)
	}
	return typed
}

func asList(t *testing.T, value any) []any {
	t.Helper()
	typed, ok := value.([]any)
	if !ok {
		t.Fatalf("expected an array, got %#v", value)
	}
	return typed
}

func TestOverviewAnalyticsDefaultsToTheLastDayByHour(t *testing.T) {
	client := newAnalyticsClient(t)
	token := client.login(t)
	client.ingestEvent(t, control.SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", Hook: "sql", Severity: "high", OccurredAt: control.MustEventTime(analyticsNow.Add(-time.Hour)), Attributes: map[string]any{"action": "block"}})

	overview := client.get(t, "/api/v1/analytics/overview", token)
	window := asMap(t, overview["window"])
	if window["from"] != "2026-03-09T10:00:00Z" || window["to"] != "2026-03-10T11:00:00Z" || window["bucket"] != "hour" {
		t.Fatalf("the default window is the last 24 hours by hour, ceiled to the hour: %v", window)
	}
	trend := asList(t, overview["attack_trend"])
	if len(trend) != 25 {
		t.Fatalf("one point per bucket, empty ones included: %d", len(trend))
	}
	if got := asMap(t, trend[24])["bucket_start"]; got != "2026-03-10T10:00:00Z" {
		t.Fatalf("the last bucket: %v", got)
	}
	attacks := asMap(t, overview["attacks"])
	if !reflect.DeepEqual(attacks, map[string]any{"total": 1.0, "blocked": 1.0, "logged": 0.0, "unknown": 0.0}) {
		t.Fatalf("attacks: %v", attacks)
	}
	for _, key := range []string{"previous_attacks", "attacks_by_severity", "fleet"} {
		asMap(t, overview[key])
	}
	for _, key := range []string{"attacks_by_hook", "attacks_by_algorithm"} {
		asList(t, overview[key])
	}
	if overview["errors"] != 0.0 {
		t.Fatalf("errors: %v", overview["errors"])
	}
}

func TestOverviewAnalyticsComparesThePeriodWithThePreviousOne(t *testing.T) {
	client := newAnalyticsClient(t)
	token := client.login(t)
	store := client.store
	at := func(value string) time.Time {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	attack := func(when string, severity, action string) {
		attributes := map[string]any{}
		if action != "" {
			attributes["action"] = action
		}
		client.ingestEvent(t, control.SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", Hook: "sql", Algorithm: "sql_userinput", Severity: severity, OccurredAt: control.MustEventTime(at(when)), Attributes: attributes})
	}
	attack("2026-03-09T00:00:00Z", "critical", "block") // first instant of the window
	attack("2026-03-09T12:00:00Z", "weird", "log")
	attack("2026-03-09T13:00:00Z", "low", "")
	attack("2026-03-10T00:00:00Z", "critical", "block") // exclusive end
	attack("2026-03-08T23:59:59Z", "high", "log")       // last second before
	attack("2026-03-08T00:00:00Z", "high", "block")     // first instant before
	attack("2026-03-07T23:59:59Z", "high", "block")     // too old
	binned := client.ingestEvent(t, control.SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", Hook: "command", Severity: "medium", OccurredAt: control.MustEventTime(at("2026-03-09T14:00:00Z")), Attributes: map[string]any{"action": "block"}})
	if _, err := store.DeleteEvents(client.adminActor(t).In(t.Context()), []string{binned}); err != nil {
		t.Fatal(err)
	}

	overview := client.get(t, "/api/v1/analytics/overview?application_id=app_default&from=2026-03-09T00:00:00Z&to=2026-03-10T00:00:00Z&bucket=day", token)
	if got := asMap(t, overview["window"]); got["from"] != "2026-03-09T00:00:00Z" || got["to"] != "2026-03-10T00:00:00Z" || got["bucket"] != "day" {
		t.Fatalf("window: %v", got)
	}
	// attacks_by_action reports unknown and the recycle bin still counts.
	if got, want := asMap(t, overview["attacks"]), (map[string]any{"total": 4.0, "blocked": 2.0, "logged": 1.0, "unknown": 1.0}); !reflect.DeepEqual(got, want) {
		t.Fatalf("attacks: %v", got)
	}
	if got, want := asMap(t, overview["previous_attacks"]), (map[string]any{"total": 2.0, "blocked": 1.0, "logged": 1.0, "unknown": 0.0}); !reflect.DeepEqual(got, want) {
		t.Fatalf("previous attacks: %v", got)
	}
	if got, want := asMap(t, overview["attacks_by_severity"]), (map[string]any{"critical": 1.0, "high": 0.0, "medium": 1.0, "low": 1.0, "info": 0.0, "unknown": 1.0}); !reflect.DeepEqual(got, want) {
		t.Fatalf("attacks by severity: %v", got)
	}
	trend := asList(t, overview["attack_trend"])
	if len(trend) != 1 || !reflect.DeepEqual(asMap(t, trend[0]), map[string]any{"bucket_start": "2026-03-09T00:00:00Z", "total": 4.0, "blocked": 2.0, "logged": 1.0}) {
		t.Fatalf("trend: %v", trend)
	}
	hooks := asList(t, overview["attacks_by_hook"])
	if len(hooks) != 2 || !reflect.DeepEqual(asMap(t, hooks[0]), map[string]any{"key": "sql", "count": 3.0}) {
		t.Fatalf("hooks: %v", hooks)
	}
}

func TestOverviewAnalyticsRefusesWindowsItCannotServe(t *testing.T) {
	client := newAnalyticsClient(t)
	token := client.login(t)
	for _, tc := range []struct {
		name, query string
		path, code  string
	}{
		{"more than 744 hourly buckets", "from=2026-02-01T00:00:00Z&to=2026-03-10T00:00:00Z", "/from", "out_of_range"},
		{"more than 366 daily buckets", "bucket=day&from=2025-01-01T00:00:00Z&to=2026-03-10T00:00:00Z", "/from", "out_of_range"},
		{"to not after from", "from=2026-03-10T00:00:00Z&to=2026-03-10T00:00:00Z", "/to", "out_of_range"},
		{"unknown bucket", "bucket=week", "/bucket", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := client.raw(t, http.MethodGet, "/api/v1/analytics/overview?"+tc.query, token, nil, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			got := asMap(t, asList(t, body["fields"])[0])
			if body["error"] != "invalid_request" || got["path"] != tc.path || got["code"] != tc.code {
				t.Fatalf("want %s %s, got %v", tc.path, tc.code, body)
			}
		})
	}
	// An environment needs its application, here as everywhere.
	rec := client.raw(t, http.MethodGet, "/api/v1/analytics/overview?environment_id=env_default", token, nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestOverviewAnalyticsFiltersByEnvironment(t *testing.T) {
	client := newAnalyticsClient(t)
	token := client.login(t)
	app, otherEnv := client.createApplication(t, "Two environments")
	staging, err := client.store.CreateEnvironment(client.adminActor(t).In(t.Context()), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{otherEnv, otherEnv, staging.ID} {
		client.ingestEvent(t, control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env, Hook: "sql", Severity: "high", OccurredAt: control.MustEventTime(analyticsNow.Add(-time.Minute))})
	}
	for env, want := range map[string]float64{"": 3, otherEnv: 2, staging.ID: 1} {
		query := "/api/v1/analytics/overview?application_id=" + app.ID
		if env != "" {
			query += "&environment_id=" + env
		}
		attacks := asMap(t, client.get(t, query, token)["attacks"])
		if attacks["total"] != want {
			t.Errorf("environment %q: want %v attacks, got %v", env, want, attacks)
		}
	}
}

func TestOverviewAnalyticsCountsTheFleetThatIsNotIgnored(t *testing.T) {
	client := newAnalyticsClient(t)
	token := client.login(t)
	ctx := t.Context()
	register := func(host, version string) control.Agent {
		agent, err := storetest.RegisterAgent(ctx, client.store, "app_default", "dev-app-secret", control.Agent{EnvironmentID: "env_default", Hostname: host, Runtime: "java", Version: version})
		if err != nil {
			t.Fatal(err)
		}
		return agent
	}
	// Versions are outdated only against a minimum an administrator set.
	if _, err := storetest.EditSystemSettings(client.adminActor(t).In(ctx), client.store, control.SystemSettingsChange{AgentMinimumVersion: control.SettingChange{Set: new("1.0.0")}}); err != nil {
		t.Fatal(err)
	}
	register("current", "1.4.0")
	register("old", "0.9.0")
	ignored := register("ignored", "0.1.0")
	if _, err := editAgent(client.adminActor(t).In(ctx), client.store, ignored.ID, control.AgentPatch{Ignored: new(true)}); err != nil {
		t.Fatal(err)
	}
	fleet := asMap(t, client.get(t, "/api/v1/analytics/overview?application_id=app_default", token)["fleet"])
	if want := (map[string]any{"total": 2.0, "online": 2.0, "offline": 0.0, "outdated": 1.0, "drift": 0.0}); !reflect.DeepEqual(fleet, want) {
		t.Fatalf("want %v, got %v", want, fleet)
	}
}

func TestAnalyticsOfAppScopedUsersCoverOnlyTheirApplications(t *testing.T) {
	f := newScopeFixture(t)
	ingest := func(appID, envID string, severity string) {
		f.client.ingestEvent(t, control.SecurityEvent{Type: "attack", ApplicationID: appID, EnvironmentID: envID, Hook: "sql", Severity: severity, OccurredAt: control.MustEventTime(time.Now().Add(-time.Minute).Truncate(time.Microsecond))})
	}
	ingest("app_default", "env_default", "high")
	ingest(f.app, f.env, "critical")
	ingest(f.app, f.env, "critical")
	admin := f.client.login(t)

	// Unfiltered, the scoped user's numbers are their own application's.
	scoped := f.client.get(t, "/api/v1/analytics/overview", f.token)
	if total := asMap(t, scoped["attacks"])["total"]; total != 1.0 {
		t.Fatalf("scoped overview counted another application: %v", scoped["attacks"])
	}
	if hooks := asList(t, scoped["attacks_by_hook"]); len(hooks) != 1 || asMap(t, hooks[0])["count"] != 1.0 {
		t.Fatalf("scoped hooks: %v", hooks)
	}
	observed := newTestClientWithServer(t, NewServer(telemetry{Store: f.client.store, rows: []telemetryRow{
		{applicationID: "app_default", environmentID: "env_default", at: time.Now().Add(-time.Minute), latency: &control.HookLatency{Hook: "sql", Samples: 1}},
		{applicationID: f.app, environmentID: f.env, at: time.Now().Add(-time.Minute), latency: &control.HookLatency{Hook: "sql", Samples: 2}},
	}}, discardLogger()))
	if latency := asList(t, asMap(t, observed.get(t, "/api/v1/analytics/observability", f.token)["detection_latency"])["items"]); len(latency) != 1 || asMap(t, latency[0])["samples"] != 1.0 {
		t.Fatalf("scoped observability counted another application: %v", latency)
	}
	// The administrator's unfiltered numbers cover both.
	if total := asMap(t, f.client.get(t, "/api/v1/analytics/overview", admin)["attacks"])["total"]; total != 3.0 {
		t.Fatalf("installation-wide overview: %v", total)
	}
	// Naming another application is hidden like the application itself.
	for _, path := range []string{"/api/v1/analytics/overview?application_id=" + f.app, "/api/v1/analytics/observability?application_id=" + f.app, "/api/v1/analytics/overview?application_id=" + f.app + "&environment_id=" + f.env} {
		assertErrorBody(t, f.client.raw(t, http.MethodGet, path, f.token, nil, nil), http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	}
}

func TestObservabilityAnalyticsReportsEachDataset(t *testing.T) {
	tel := &telemetry{Store: testStore(t, func() time.Time { return analyticsNow })}
	client := analyticsClient(t, tel)
	token := client.login(t)
	app, prodEnv := client.createApplication(t, "Observed")
	staging, err := client.store.CreateEnvironment(client.adminActor(t).In(t.Context()), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	tel.rows = []telemetryRow{
		{applicationID: app.ID, environmentID: prodEnv, at: analyticsNow.Add(-time.Hour), rule: &control.RuleOverhead{Hook: "sql", Algorithm: "sql_userinput", Executions: 10, Blocked: 2, AverageLatencyUS: 5, MaxLatencyUS: 9}},
		{applicationID: app.ID, environmentID: staging.ID, at: analyticsNow.Add(-time.Hour), rule: &control.RuleOverhead{Hook: "command", Algorithm: "cmd_userinput", Executions: 4, AverageLatencyUS: 2, MaxLatencyUS: 3}},
		{applicationID: app.ID, environmentID: prodEnv, at: analyticsNow.Add(-time.Minute), latency: &control.HookLatency{Hook: "sql", Samples: 1, AverageLatencyUS: 120, P50LatencyUS: 120, P95LatencyUS: 120, MaxLatencyUS: 120}},
		{applicationID: app.ID, environmentID: staging.ID, at: analyticsNow.Add(-time.Minute), latency: &control.HookLatency{Hook: "sql", Samples: 2, AverageLatencyUS: 120, P50LatencyUS: 120, P95LatencyUS: 120, MaxLatencyUS: 120}},
	}

	report := client.get(t, "/api/v1/analytics/observability?application_id="+app.ID+"&environment_id="+prodEnv, token)
	if window := asMap(t, report["window"]); window["from"] != "2026-03-09T10:30:00Z" || window["to"] != "2026-03-10T10:30:00Z" {
		t.Fatalf("default window is the last 24 hours, not aligned: %v", window)
	}
	rules := asMap(t, report["rule_overhead"])
	items := asList(t, rules["items"])
	if rules["available"] != true || len(items) != 1 {
		t.Fatalf("environment_id narrows rule overhead: %v", rules)
	}
	rule := asMap(t, items[0])
	if rule["algorithm"] != "sql_userinput" || rule["hook"] != "sql" || rule["executions"] != 10.0 || rule["average_latency_us"] != 5.0 || rule["max_latency_us"] != 9.0 {
		t.Fatalf("rule overhead keyed by algorithm: %v", rule)
	}
	for _, member := range []string{"policy_id", "policy_name", "policy_version", "p95_latency_us"} {
		if _, present := rule[member]; present {
			t.Errorf("an unattributed sample carries no %s: %v", member, rule)
		}
	}
	latency := asMap(t, report["detection_latency"])
	if hooks := asList(t, latency["items"]); latency["available"] != true || len(hooks) != 1 || asMap(t, hooks[0])["samples"] != 1.0 {
		t.Fatalf("environment_id narrows detection latency: %v", latency)
	}
	// A window with nothing in it is available and empty.
	empty := client.get(t, "/api/v1/analytics/observability?from=2026-01-01T00:00:00Z&to=2026-01-02T00:00:00Z", token)
	for _, dataset := range []string{"rule_overhead", "detection_latency", "agent_overhead", "policy_performance"} {
		got := asMap(t, empty[dataset])
		if got["available"] != true || len(asList(t, got["items"])) != 0 {
			t.Errorf("%s: an empty window is available with no items: %v", dataset, got)
		}
	}
}

// telemetry answers observability from the rows it holds, filtered the way the
// analytics store filters them: by the caller's scope, and by the query's
// application, environment and window, unbounded on a side left zero. Computing the
// numbers is the analytics store's work (the clickhouse package's observability
// tests hold it to that); these tests check what the API asks for and how it
// answers.
type telemetry struct {
	control.Store
	rows []telemetryRow
}

type telemetryRow struct {
	applicationID, environmentID string
	at                           time.Time
	rule                         *control.RuleOverhead
	latency                      *control.HookLatency
	agent                        *control.AgentOverhead
}

func (tel telemetry) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	report := control.NewObservabilityReport()
	report.RuleOverhead.Available, report.DetectionLatency.Available = true, true
	report.AgentOverhead.Available, report.PolicyPerformance.Available = true, true
	for _, row := range tel.rows {
		if !tenancy.FromContext(ctx).Matches(row.applicationID, query.ApplicationID) ||
			(query.EnvironmentID != "" && query.EnvironmentID != row.environmentID) ||
			(!query.From.IsZero() && row.at.Before(query.From)) || (!query.To.IsZero() && !row.at.Before(query.To)) {
			continue
		}
		if row.rule != nil {
			report.RuleOverhead.Items = append(report.RuleOverhead.Items, *row.rule)
		}
		if row.latency != nil {
			report.DetectionLatency.Items = append(report.DetectionLatency.Items, *row.latency)
		}
		if row.agent != nil {
			report.AgentOverhead.Items = append(report.AgentOverhead.Items, *row.agent)
			if report.MaxAgentCPUOverheadPCT == nil || *report.MaxAgentCPUOverheadPCT < row.agent.CPUOverheadPCT {
				report.MaxAgentCPUOverheadPCT = &row.agent.CPUOverheadPCT
			}
		}
	}
	return report, nil
}

// preciseTelemetry answers with averages that a 32-bit float cannot hold:
// 16777217 is the first integer above 2^24.
type preciseTelemetry struct{ control.Store }

func (preciseTelemetry) Observability(context.Context, control.ObservabilityQuery) (control.ObservabilityReport, error) {
	report := control.NewObservabilityReport()
	const precise = 16777217
	report.RuleOverhead = control.Dataset[control.RuleOverhead]{Available: true, Items: []control.RuleOverhead{{Hook: "sql", Algorithm: "a", AverageLatencyUS: precise}}}
	report.DetectionLatency = control.Dataset[control.HookLatency]{Available: true, Items: []control.HookLatency{{Hook: "sql", AverageLatencyUS: precise, P95LatencyUS: 3_000_000_000}}}
	report.AgentOverhead = control.Dataset[control.AgentOverhead]{Available: true, Items: []control.AgentOverhead{{AgentID: "agt", CPUOverheadPCT: precise}}}
	report.PolicyPerformance = control.Dataset[control.PolicyPerformance]{Available: true, Items: []control.PolicyPerformance{{PolicyID: "pol", CPUOverheadPCT: precise}}}
	return report, nil
}

func TestObservabilityAnalyticsKeepsTheStoresDoublePrecision(t *testing.T) {
	client := analyticsClient(t, preciseTelemetry{testStore(t, func() time.Time { return analyticsNow })})
	report := client.get(t, "/api/v1/analytics/observability", client.login(t))
	for dataset, member := range map[string]string{
		"rule_overhead": "average_latency_us", "detection_latency": "average_latency_us",
		"agent_overhead": "cpu_overhead_pct", "policy_performance": "cpu_overhead_pct",
	} {
		got := asMap(t, asList(t, asMap(t, report[dataset])["items"])[0])[member]
		if got != 16777217.0 {
			t.Errorf("%s.%s = %v, want 16777217", dataset, member, got)
		}
	}
	// A latency beyond 32 bits is a plain integer of the contract.
	if got := asMap(t, asList(t, asMap(t, report["detection_latency"])["items"])[0])["p95_latency_us"]; got != 3e9 {
		t.Errorf("p95_latency_us = %v, want 3000000000", got)
	}
}

// unavailableTelemetry is a store whose telemetry storage is down.
type unavailableTelemetry struct{ control.Store }

func (unavailableTelemetry) Observability(context.Context, control.ObservabilityQuery) (control.ObservabilityReport, error) {
	return control.NewObservabilityReport(), nil
}

func TestObservabilityAnalyticsSaysWhichDatasetsAreUnavailable(t *testing.T) {
	client := analyticsClient(t, unavailableTelemetry{testStore(t, func() time.Time { return analyticsNow })})
	report := client.get(t, "/api/v1/analytics/observability", client.login(t))
	for _, dataset := range []string{"rule_overhead", "detection_latency", "agent_overhead", "policy_performance"} {
		got := asMap(t, report[dataset])
		items, isList := got["items"].([]any)
		if got["available"] != false || !isList || len(items) != 0 {
			t.Errorf("%s: want available false with an empty list, got %v", dataset, got)
		}
	}
}

// mixedTelemetry answers with one dataset down and three holding rows.
type mixedTelemetry struct {
	control.Store
	down string
}

func (m mixedTelemetry) Observability(context.Context, control.ObservabilityQuery) (control.ObservabilityReport, error) {
	report := control.NewObservabilityReport()
	if m.down != "rule_overhead" {
		report.RuleOverhead = control.Dataset[control.RuleOverhead]{Available: true, Items: []control.RuleOverhead{{Hook: "sql", Algorithm: "rule_row", Executions: 1}}}
	}
	if m.down != "detection_latency" {
		report.DetectionLatency = control.Dataset[control.HookLatency]{Available: true, Items: []control.HookLatency{{Hook: "latency_row", Samples: 1}}}
	}
	if m.down != "agent_overhead" {
		report.AgentOverhead = control.Dataset[control.AgentOverhead]{Available: true, Items: []control.AgentOverhead{{AgentID: "agent_row", Samples: 1}}}
	}
	if m.down != "policy_performance" {
		report.PolicyPerformance = control.Dataset[control.PolicyPerformance]{Available: true, Items: []control.PolicyPerformance{{PolicyID: "policy_row", Samples: 1}}}
	}
	return report, nil
}

func TestObservabilityAnalyticsDatasetsAreAvailableIndependently(t *testing.T) {
	rows := map[string]string{"rule_overhead": "rule_row", "detection_latency": "latency_row", "agent_overhead": "agent_row", "policy_performance": "policy_row"}
	store := testStore(t, func() time.Time { return analyticsNow })
	for down := range rows {
		t.Run(down, func(t *testing.T) {
			client := analyticsClient(t, mixedTelemetry{store, down})
			report := client.get(t, "/api/v1/analytics/observability", client.login(t))
			for dataset, row := range rows {
				got := asMap(t, report[dataset])
				items := asList(t, got["items"])
				if dataset == down {
					if got["available"] != false || len(items) != 0 {
						t.Errorf("%s: want unavailable and empty, got %v", dataset, got)
					}
					continue
				}
				if got["available"] != true || len(items) != 1 || !strings.Contains(fmt.Sprint(items[0]), row) {
					t.Errorf("%s: want available with %s while %s is down, got %v", dataset, row, down, got)
				}
			}
		})
	}
}

func TestObservabilityAnalyticsRefusesAnEmptyRange(t *testing.T) {
	client := newAnalyticsClient(t)
	rec := client.raw(t, http.MethodGet, "/api/v1/analytics/observability?"+url.Values{"from": {"2026-03-10T00:00:00Z"}, "to": {"2026-03-09T00:00:00Z"}}.Encode(), client.login(t), nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
}
