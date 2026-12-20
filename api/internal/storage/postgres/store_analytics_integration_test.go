package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// observabilityStub answers Observability with a fixed report and records the
// query it was asked.
type observabilityStub struct {
	captureAnalytics
	report control.ObservabilityReport
	asked  control.ObservabilityQuery
}

func (o *observabilityStub) Observability(_ context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	o.asked = query
	return o.report, nil
}

func TestPostgresObservabilityWithoutAnalyticsStorageIsUnavailableNotEmpty(t *testing.T) {
	store, _ := openSeededStore(t)
	store.WithEventAnalytics(nil)
	report, err := store.Observability(t.Context(), control.ObservabilityQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if report.RuleOverhead.Available || report.DetectionLatency.Available || report.AgentOverhead.Available || report.PolicyPerformance.Available {
		t.Fatalf("no analytics storage: every dataset is unavailable: %+v", report)
	}
	if report.RuleOverhead.Items == nil || report.DetectionLatency.Items == nil || report.AgentOverhead.Items == nil || report.PolicyPerformance.Items == nil {
		t.Fatalf("items are never nil: %+v", report)
	}
}

func TestPostgresObservabilityNamesAttributedPoliciesAndPassesTheQueryOn(t *testing.T) {
	store, admin := openSeededStore(t)
	policy, err := store.CreatePolicy(admin.In(t.Context()), control.PolicyDraft{Name: "Observed " + control.NewID("pol")})
	if err != nil {
		t.Fatal(err)
	}
	stub := &observabilityStub{report: control.NewObservabilityReport()}
	stub.report.RuleOverhead = control.Dataset[control.RuleOverhead]{Available: true, Items: []control.RuleOverhead{
		{Algorithm: "sql_userinput", Hook: "sql", PolicyID: policy.ID, PolicyVersion: 1},
		{Algorithm: "cmd_userinput", Hook: "command"},
	}}
	store.WithEventAnalytics(stub)
	t.Cleanup(func() { store.WithEventAnalytics(nil) })

	query := control.ObservabilityQuery{Scope: tenancy.Only("app_a"), ApplicationID: "app_a", EnvironmentID: "env_a", From: time.Unix(100, 0), To: time.Unix(200, 0)}
	report, err := store.Observability(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	items := report.RuleOverhead.Items
	if len(items) != 2 || items[0].PolicyName != policy.Name || items[1].PolicyName != "" || items[1].PolicyID != "" {
		t.Fatalf("an attributed policy is named, an unattributed sample is not: %+v", items)
	}
	if !reflect.DeepEqual(stub.asked, query) {
		t.Fatalf("scope, environment and window reach the analytics store: %+v", stub.asked)
	}
}

// populatedReport is a report whose four datasets all have rows, with rule
// overhead attributed to the given policy ids.
func populatedReport(policyIDs ...string) control.ObservabilityReport {
	report := control.NewObservabilityReport()
	items := make([]control.RuleOverhead, len(policyIDs))
	for i, id := range policyIDs {
		items[i] = control.RuleOverhead{Algorithm: "sql_userinput", Hook: "sql", PolicyID: id, PolicyVersion: 1, Executions: 10}
	}
	report.RuleOverhead = control.Dataset[control.RuleOverhead]{Available: true, Items: items}
	report.DetectionLatency = control.Dataset[control.HookLatency]{Available: true, Items: []control.HookLatency{{Hook: "sql", Samples: 3, P95LatencyUS: 90}}}
	report.AgentOverhead = control.Dataset[control.AgentOverhead]{Available: true, Items: []control.AgentOverhead{{AgentID: "agt_a", Samples: 2, CPUOverheadPCT: 3}}}
	report.PolicyPerformance = control.Dataset[control.PolicyPerformance]{Available: true, Items: []control.PolicyPerformance{{PolicyID: "pol_a", PolicyVersion: 1, Samples: 2}}}
	cpu := 3.0
	report.MaxAgentCPUOverheadPCT = &cpu
	return report
}

// Naming policies is an extra: an id the database cannot represent, or a lookup
// that fails, leaves the names off and every dataset in the report.
func TestPostgresObservabilityKeepsEveryDatasetWhenPolicyNamesCannotBeLookedUp(t *testing.T) {
	policyName := func(store *Store, admin storetest.Actor) control.Policy {
		policy, err := store.CreatePolicy(admin.In(t.Context()), control.PolicyDraft{Name: "Named " + control.NewID("pol")})
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	check := func(t *testing.T, store *Store, ctx context.Context, report control.ObservabilityReport, wantNames map[string]string) {
		t.Helper()
		stub := &observabilityStub{report: report}
		store.WithEventAnalytics(stub)
		t.Cleanup(func() { store.WithEventAnalytics(nil) })
		got, err := store.Observability(ctx, control.ObservabilityQuery{})
		if err != nil {
			t.Fatalf("a name that cannot be looked up must not fail the report: %v", err)
		}
		for i, item := range got.RuleOverhead.Items {
			if want := wantNames[item.PolicyID]; item.PolicyName != want {
				t.Errorf("rule overhead %d (policy %q) is named %q, want %q", i, item.PolicyID, item.PolicyName, want)
			}
			got.RuleOverhead.Items[i].PolicyName = ""
		}
		if want := populatedReport(policyIDs(report)...); !reflect.DeepEqual(got, want) {
			t.Errorf("every dataset survives:\nwant %+v\ngot  %+v", want, got)
		}
	}

	t.Run("ids the database cannot store", func(t *testing.T) {
		store, admin := openSeededStore(t)
		policy := policyName(store, admin)
		check(t, store, t.Context(), populatedReport("pol\x00nul", policy.ID, "pol\xffbytes"), map[string]string{policy.ID: policy.Name})
	})
	t.Run("a lookup that fails", func(t *testing.T) {
		store := NewStore(openScratchDB(t), time.Now)
		// The scratch schema's table shadows the public one, so the lookup fails.
		if _, err := store.db.ExecContext(t.Context(), `ALTER TABLE policies RENAME COLUMN name TO label`); err != nil {
			t.Fatal(err)
		}
		check(t, store, t.Context(), populatedReport("pol_a", "pol_b"), nil)
	})
	t.Run("a cancelled request still fails", func(t *testing.T) {
		store, admin := openSeededStore(t)
		policy := policyName(store, admin)
		store.WithEventAnalytics(&observabilityStub{report: populatedReport(policy.ID)})
		t.Cleanup(func() { store.WithEventAnalytics(nil) })
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := store.Observability(ctx, control.ObservabilityQuery{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("a cancelled request fails as a whole: %v", err)
		}
	})
}

func policyIDs(report control.ObservabilityReport) []string {
	ids := make([]string, len(report.RuleOverhead.Items))
	for i, item := range report.RuleOverhead.Items {
		ids[i] = item.PolicyID
	}
	return ids
}

// overviewFixture is an application with its production environment and a
// window of two hours from which the tests below ask for an overview. The
// returned function ingests one attack of the window through the store it is
// given.
func overviewFixture(t *testing.T, store *Store, admin storetest.Actor) (control.OverviewQuery, func(on *Store, severity, hook, action string)) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Snapshot " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)
	reporting := storetest.AsAgentOf(t, store, app)
	t.Cleanup(func() {
		for _, statement := range []string{`DELETE FROM alert_deliveries WHERE application_id = $1`, `DELETE FROM event_ingest_outbox WHERE application_id = $1`} {
			if _, err := store.db.ExecContext(context.Background(), statement, app.ID); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
	ingest := func(on *Store, severity, hook, action string) {
		t.Helper()
		if _, err := on.IngestEvent(reporting, control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, Severity: severity, Hook: hook,
			Message: "m", Attributes: map[string]any{"action": action}, OccurredAt: control.MustEventTime(from.Add(time.Minute))}); err != nil {
			t.Fatal(err)
		}
	}
	return control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, Window: control.AnalyticsWindow{From: from, To: from.Add(2 * time.Hour), Bucket: control.BucketHour}}, ingest
}

// anotherStore is a store of its own over a pool of its own, as a second server
// replica would be.
func anotherStore(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open("pgx", os.Getenv("OHMYRASP_POSTGRES_TEST_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewStore(db, time.Now)
}

func TestPostgresOverviewReadsOneSnapshot(t *testing.T) {
	store, admin := openSeededStore(t)
	query, ingest := overviewFixture(t, store, admin)
	ingest(store, "high", "sql", "block")
	ingest(store, "low", "sql", "log")

	// An attack commits, on a connection that is not the overview's, after the
	// first query: the severity and ranking queries must not see it, or the
	// response contradicts itself.
	writer := anotherStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	arrived := false
	overview, err := store.overview(ctx, query, func(string, int) {
		if !arrived {
			arrived = true
			ingest(writer, "critical", "command", "block")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	severities := overview.AttacksBySeverity
	classified := severities.Critical + severities.High + severities.Medium + severities.Low + severities.Info + severities.Unknown
	hooked := 0
	for _, hook := range overview.AttacksByHook {
		hooked += hook.Count
	}
	if overview.Attacks.Total != 2 || classified != 2 || hooked != 2 {
		t.Fatalf("total %d, severities %d, hooks %d: all must describe the same two attacks", overview.Attacks.Total, classified, hooked)
	}
	if after, err := store.Overview(ctx, query); err != nil || after.Attacks.Total != 3 {
		t.Fatalf("the next overview sees the arrival: %+v %v", after.Attacks, err)
	}
}

// Classes are folded in SQL, so a flood of distinct spellings in one bucket
// costs the database a handful of rows, not one per spelling.
func TestPostgresOverviewQueriesReturnBoundedRows(t *testing.T) {
	store, admin := openSeededStore(t)
	query, ingest := overviewFixture(t, store, admin)
	for i := range 60 {
		ingest(store, fmt.Sprintf("sev%02d", i), fmt.Sprintf("hook%02d", i), fmt.Sprintf("act%02d", i))
	}
	rowCounts := map[string]int{}
	overview, err := store.overview(t.Context(), query, func(name string, rows int) { rowCounts[name] = rows })
	if err != nil {
		t.Fatal(err)
	}
	// One bucket of unknown actions, one unknown severity, the ranking limit
	// for hooks, no algorithms, no errors.
	if want := (map[string]int{"trend": 1, "severity": 1, "hooks": control.OverviewTopCount, "algorithms": 0, "errors": 1}); !reflect.DeepEqual(rowCounts, want) {
		t.Fatalf("rows per query: want %v, got %v", want, rowCounts)
	}
	if overview.Attacks.Unknown != 60 || overview.AttacksBySeverity.Unknown != 60 {
		t.Fatalf("every spelling still counts: %+v %+v", overview.Attacks, overview.AttacksBySeverity)
	}
}

// TestPostgresStoreOverviewCounts runs one set of attacks, errors and
// recycle-bin events through the store's Overview and checks every figure of the
// window and of the window before it.
func TestPostgresStoreOverviewCounts(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Overview " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	prod, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	staging, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	reporting := storetest.AsAgentOf(t, store, app)

	from := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)
	window := control.AnalyticsWindow{From: from, To: from.Add(6 * time.Hour), Bucket: control.BucketHour}
	jst := time.FixedZone("JST", 9*3600)
	ingest := func(environmentID, eventType string, at time.Time, severity, hook, algorithm, action string) string {
		t.Helper()
		attributes := map[string]any{}
		if action != "" {
			attributes["action"] = action
		}
		event, err := store.IngestEvent(reporting, control.SecurityEvent{
			Type: eventType, ApplicationID: app.ID, EnvironmentID: environmentID, Severity: severity,
			Hook: hook, Algorithm: algorithm, Message: "m", Attributes: attributes, OccurredAt: storetest.EventTime(at),
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", eventType, err)
		}
		return event.ID
	}
	// In the window: the start is included, a millisecond before the next hour
	// is still that hour, and the same instant in another zone lands in the
	// same bucket.
	ingest(prod.ID, "attack", from, "critical", "sql", "SQL_USERINPUT", "block")
	ingest(prod.ID, "attack", from.Add(time.Hour-time.Millisecond), "HIGH", "sql", "sql_userinput", "log")
	ingest(prod.ID, "attack", from.Add(time.Hour).In(jst), "bogus", "command", "cmd_x", "")
	binned := ingest(prod.ID, "attack", from.Add(6*time.Hour-time.Second), "medium", "sql", "", "BLOCK")
	ingest(prod.ID, "error", from.Add(2*time.Hour), "low", "diagnostic", "hook_miss", "")
	ingest(prod.ID, "hook", from.Add(2*time.Hour), "high", "sql", "", "block")
	ingest(staging.ID, "attack", from.Add(2*time.Hour), "critical", "sql", "sql_userinput", "block")
	// Before the window, in the window before it.
	ingest(prod.ID, "attack", from.Add(-time.Second), "low", "sql", "", "log")
	ingest(prod.ID, "attack", from.Add(-5*time.Hour), "low", "sql", "", "block")
	// Outside both: the exclusive end, an error after it, and older than the previous window.
	ingest(prod.ID, "attack", window.To, "critical", "sql", "", "block")
	ingest(prod.ID, "error", window.To.Add(time.Hour), "low", "diagnostic", "hook_miss", "")
	ingest(prod.ID, "attack", from.Add(-6*time.Hour-time.Second), "critical", "sql", "", "block")
	// The recycle bin is not excluded from analytics.
	if _, err := store.DeleteEvents(admin.In(ctx), []string{binned}); err != nil {
		t.Fatalf("recycle: %v", err)
	}

	overview, err := store.Overview(ctx, control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, EnvironmentID: prod.ID, Window: window})
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if want := (control.AttackCounts{Total: 4, Blocked: 2, Logged: 1, Unknown: 1}); overview.Attacks != want {
		t.Errorf("attacks: want %+v, got %+v", want, overview.Attacks)
	}
	if want := (control.AttackCounts{Total: 2, Blocked: 1, Logged: 1}); overview.PreviousAttacks != want {
		t.Errorf("previous attacks: want %+v, got %+v", want, overview.PreviousAttacks)
	}
	wantTrend := make([]control.TrendPoint, 6)
	for i := range wantTrend {
		wantTrend[i].BucketStart = from.Add(time.Duration(i) * time.Hour)
	}
	wantTrend[0] = control.TrendPoint{BucketStart: from, Total: 2, Blocked: 1, Logged: 1}
	wantTrend[1].Total = 1
	wantTrend[5].Total, wantTrend[5].Blocked = 1, 1
	if !reflect.DeepEqual(overview.AttackTrend, wantTrend) {
		t.Errorf("trend: want %+v, got %+v", wantTrend, overview.AttackTrend)
	}
	if want := (control.SeverityCounts{Critical: 1, High: 1, Medium: 1, Unknown: 1}); overview.AttacksBySeverity != want {
		t.Errorf("severity: want %+v, got %+v", want, overview.AttacksBySeverity)
	}
	if want := []control.KeyCount{{Key: "sql", Count: 3}, {Key: "command", Count: 1}}; !reflect.DeepEqual(overview.AttacksByHook, want) {
		t.Errorf("hooks: want %+v, got %+v", want, overview.AttacksByHook)
	}
	if want := []control.KeyCount{{Key: control.CanonicalAlgorithm("sql_userinput"), Count: 2}, {Key: "cmd_x", Count: 1}}; !reflect.DeepEqual(overview.AttacksByAlgorithm, want) {
		t.Errorf("algorithms: want %+v, got %+v", want, overview.AttacksByAlgorithm)
	}
	if overview.Errors != 1 {
		t.Errorf("errors: want 1, got %d", overview.Errors)
	}
	if overview.Window != window {
		t.Errorf("window: want %+v, got %+v", window, overview.Window)
	}

	// Without the environment filter the staging attack counts too.
	whole, err := store.Overview(ctx, control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, Window: window})
	if err != nil {
		t.Fatalf("overview of the application: %v", err)
	}
	if want := (control.AttackCounts{Total: 5, Blocked: 3, Logged: 1, Unknown: 1}); whole.Attacks != want {
		t.Errorf("application attacks: want %+v, got %+v", want, whole.Attacks)
	}

	// Scope narrows an unfiltered query, and an empty scope sees nothing.
	own, err := store.Overview(ctx, control.OverviewQuery{Scope: tenancy.Only(app.ID), Window: window})
	if err != nil {
		t.Fatalf("overview in scope: %v", err)
	}
	if own.Attacks != whole.Attacks {
		t.Errorf("scoped to the application: want %+v, got %+v", whole.Attacks, own.Attacks)
	}
	for _, scope := range []tenancy.Scope{tenancy.Only("app_elsewhere"), tenancy.Only()} {
		hidden, err := store.Overview(ctx, control.OverviewQuery{Scope: scope, ApplicationID: "", Window: window})
		if err != nil {
			t.Fatalf("overview in scope %v: %v", scope, err)
		}
		if hidden.Attacks.Total != 0 || hidden.PreviousAttacks.Total != 0 || hidden.Errors != 0 || len(hidden.AttacksByHook) != 0 {
			t.Errorf("scope %v leaked: %+v", scope, hidden)
		}
		if len(hidden.AttackTrend) != 6 {
			t.Errorf("scope %v: the trend stays zero-filled, got %+v", scope, hidden.AttackTrend)
		}
	}
}

// TestPostgresStoreOverviewFoldsSpellings ingests attacks whose severity, hook,
// algorithm and action are spelled in ways the overview must fold together: the
// historical severity names, case and padding, and more than 500 distinct
// unrecognized values that a cap applied before folding would cut off. Its
// scenario returns the application whose events it ingested, for
// withOutboxCleanup to remove.
func TestPostgresStoreOverviewFoldsSpellings(t *testing.T) {
	store, admin := openSeededStore(t)
	withOutboxCleanup(t, store, func() (applicationID string) {
		ctx := t.Context()
		app, prod, window := overviewApplication(t, store, admin, "Spellings")
		reporting := storetest.AsAgentOf(t, store, app)
		ingest := func(severity, hook, algorithm, action string) {
			t.Helper()
			if _, err := store.IngestEvent(reporting, control.SecurityEvent{
				Type: "attack", ApplicationID: app.ID, EnvironmentID: prod.ID, Severity: severity, Hook: hook,
				Algorithm: algorithm, Message: "m", Attributes: map[string]any{"action": action}, OccurredAt: storetest.EventTime(window.From.Add(time.Minute)),
			}); err != nil {
				t.Fatalf("ingest: %v", err)
			}
		}
		for i := range 501 {
			ingest(fmt.Sprintf("sev%03d", i), fmt.Sprintf("a%03d", i), fmt.Sprintf("alg%03d", i), fmt.Sprintf("act%03d", i))
		}
		// Hooks and algorithms that sort after all the others and are spelled three
		// ways each, so they rank first only once they are folded.
		for _, padding := range []string{"", " ", "\t"} {
			ingest(padding+"CRITICAL", "zz"+padding, "sql_userinput"+padding, "BLOCK"+padding)
		}
		for _, severity := range []string{"fatal", "Error", "warning", " WARN ", "notice", "debug", ""} {
			ingest(severity, "", "", "")
		}

		overview, err := store.Overview(ctx, control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, Window: window})
		if err != nil {
			t.Fatalf("overview: %v", err)
		}
		if want := (control.AttackCounts{Total: 511, Blocked: 3, Unknown: 508}); overview.Attacks != want {
			t.Errorf("attacks: want %+v, got %+v", want, overview.Attacks)
		}
		// 3 critical + fatal; Error; warning and WARN; notice; debug. Unknown is
		// the 501 invented spellings and the empty one.
		if want := (control.SeverityCounts{Critical: 4, High: 1, Medium: 2, Low: 1, Info: 1, Unknown: 502}); overview.AttacksBySeverity != want {
			t.Errorf("severity: want %+v, got %+v", want, overview.AttacksBySeverity)
		}
		wantHooks := []control.KeyCount{{Key: "zz", Count: 3}}
		wantAlgorithms := []control.KeyCount{{Key: control.CanonicalAlgorithm("sql_userinput"), Count: 3}}
		for i := range control.OverviewTopCount - 1 {
			wantHooks = append(wantHooks, control.KeyCount{Key: fmt.Sprintf("a%03d", i), Count: 1})
			wantAlgorithms = append(wantAlgorithms, control.KeyCount{Key: fmt.Sprintf("alg%03d", i), Count: 1})
		}
		if !reflect.DeepEqual(overview.AttacksByHook, wantHooks) {
			t.Errorf("hooks:\nwant %+v\ngot  %+v", wantHooks, overview.AttacksByHook)
		}
		if !reflect.DeepEqual(overview.AttacksByAlgorithm, wantAlgorithms) {
			t.Errorf("algorithms:\nwant %+v\ngot  %+v", wantAlgorithms, overview.AttacksByAlgorithm)
		}
		return app.ID
	})
}

// TestPostgresStoreOverviewCountsEventsUntilTheyArePurged follows an attack and
// a performance sample through the recycle bin: the overview, the event totals
// and, where the store serves them, detection latency and agent overhead count
// them while they are live, recycled, restored and recycled again, and stop
// once they are purged.
func TestPostgresStoreOverviewCountsEventsUntilTheyArePurged(t *testing.T) {
	store, admin := openSeededStore(t)
	withOutboxCleanup(t, store, func() (applicationID string) {
		ctx := t.Context()
		app, prod, window := overviewApplication(t, store, admin, "Lifecycle")
		reporting := storetest.AsAgentOf(t, store, app)
		var ids []string
		for _, event := range []control.SecurityEvent{
			{Type: "attack", Severity: "high", Hook: "sql", Algorithm: "sql_userinput", Attributes: map[string]any{"action": "block", "latency_us": 640}},
			{Type: "performance", Severity: "low", AgentID: "agt_lifecycle", Attributes: map[string]any{"cpu_overhead_pct": 2.5}},
		} {
			event.ApplicationID, event.EnvironmentID, event.Message, event.OccurredAt = app.ID, prod.ID, "m", storetest.EventTime(window.From.Add(time.Minute))
			ingested, err := store.IngestEvent(reporting, event)
			if err != nil {
				t.Fatalf("ingest %s: %v", event.Type, err)
			}
			ids = append(ids, ingested.ID)
		}
		counted := func(stage string, want int) {
			t.Helper()
			overview, err := store.Overview(ctx, control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, Window: window})
			if err != nil {
				t.Fatalf("%s: overview: %v", stage, err)
			}
			trend := 0
			for _, point := range overview.AttackTrend {
				trend += point.Total
			}
			if overview.Attacks != (control.AttackCounts{Total: want, Blocked: want}) || trend != want ||
				overview.AttacksBySeverity != (control.SeverityCounts{High: want}) || len(overview.AttacksByHook) != want || len(overview.AttacksByAlgorithm) != want {
				t.Errorf("%s: expected the overview to count %d attack, got %+v", stage, want, overview)
			}
			totals, err := store.EventTotals(ctx, tenancy.Only(app.ID))
			if err != nil {
				t.Fatalf("%s: totals: %v", stage, err)
			}
			if totals.ByType["attack"] != want || totals.ByType["performance"] != want || totals.BySeverity["high"] != want || totals.BySeverity["low"] != want {
				t.Errorf("%s: expected the totals to count %d of each event, got %+v", stage, want, totals)
			}
			report, err := store.Observability(ctx, control.ObservabilityQuery{Scope: tenancy.All(), ApplicationID: app.ID, From: window.From, To: window.To})
			if err != nil {
				t.Fatalf("%s: observability: %v", stage, err)
			}
			if report.DetectionLatency.Available && len(report.DetectionLatency.Items) != want {
				t.Errorf("%s: expected %d detection latency rows, got %+v", stage, want, report.DetectionLatency.Items)
			}
			if report.AgentOverhead.Available && len(report.AgentOverhead.Items) != want {
				t.Errorf("%s: expected %d agent overhead rows, got %+v", stage, want, report.AgentOverhead.Items)
			}
		}
		step := func(name string, batch func(context.Context, []string) ([]string, error)) {
			t.Helper()
			if changed, err := batch(admin.In(ctx), ids); err != nil || len(changed) != len(ids) {
				t.Fatalf("%s: %v, %v", name, changed, err)
			}
		}
		counted("live", 1)
		step("recycle", store.DeleteEvents)
		counted("recycled", 1)
		step("restore", store.RestoreEvents)
		counted("restored", 1)
		step("recycle again", store.DeleteEvents)
		counted("recycled again", 1)
		step("purge", store.PurgeEvents)
		counted("purged", 0)
		return app.ID
	})
}

// overviewApplication is an application with a production environment and a
// two-hour window of the overview, for the scenarios that feed one kind of
// attack through the store.
func overviewApplication(t *testing.T, store control.Store, admin storetest.Actor, label string) (control.Application, control.Environment, control.AnalyticsWindow) {
	t.Helper()
	app, err := store.CreateApplication(admin.In(t.Context()), control.Application{Name: label + " " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	prod, err := store.CreateEnvironment(admin.In(t.Context()), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	from := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)
	return app, prod, control.AnalyticsWindow{From: from, To: from.Add(2 * time.Hour), Bucket: control.BucketHour}
}

// TestPostgresStoreOverviewFoldsActionPadding checks that an action is
// classified after one ASCII trim: padding of control characters and spaces
// goes, but a no-break or ideographic space is part of the value and makes the
// action unknown. The window before gets one padded attack too. Its scenario
// returns the application it ingested for, for withOutboxCleanup to remove.
func TestPostgresStoreOverviewFoldsActionPadding(t *testing.T) {
	store, admin := openSeededStore(t)
	withOutboxCleanup(t, store, func() (applicationID string) {
		app, prod, window := overviewApplication(t, store, admin, "Padding")
		reporting := storetest.AsAgentOf(t, store, app)
		ingest := func(action string, at time.Time) {
			t.Helper()
			if _, err := store.IngestEvent(reporting, control.SecurityEvent{
				Type: "attack", ApplicationID: app.ID, EnvironmentID: prod.ID, Severity: "low", Message: "m",
				Attributes: map[string]any{"action": action}, OccurredAt: storetest.EventTime(at),
			}); err != nil {
				t.Fatalf("ingest %q: %v", action, err)
			}
		}
		in := window.From.Add(time.Minute)
		for _, action := range []string{
			"\u00a0BLOCK\u00a0", // no-break space
			"\u3000log\u3000",   // ideographic space
			"block\u00a0",
			"\x01block\x1f", // ASCII control padding
			"\tLOG\n",
			"  Blocked  ",
		} {
			ingest(action, in)
		}
		ingest("\u00a0BLOCK\u00a0", window.From.Add(-time.Minute))

		overview, err := store.Overview(t.Context(), control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, Window: window})
		if err != nil {
			t.Fatalf("overview: %v", err)
		}
		if want := (control.AttackCounts{Total: 6, Blocked: 2, Logged: 1, Unknown: 3}); overview.Attacks != want {
			t.Errorf("attacks: want %+v, got %+v", want, overview.Attacks)
		}
		if want := (control.AttackCounts{Total: 1, Unknown: 1}); overview.PreviousAttacks != want {
			t.Errorf("previous attacks: want %+v, got %+v", want, overview.PreviousAttacks)
		}
		return app.ID
	})
}

// TestPostgresStoreOverviewFoldsAlgorithmAliases ingests attacks under two
// genuine aliases of one algorithm. Twelve other algorithms have three attacks
// each and the aliases two each, so neither spelling reaches the top ten alone
// and the folded algorithm, with four, ranks first. Its scenario returns the
// application it ingested for, for withOutboxCleanup to remove.
func TestPostgresStoreOverviewFoldsAlgorithmAliases(t *testing.T) {
	store, admin := openSeededStore(t)
	withOutboxCleanup(t, store, func() (applicationID string) {
		const alias, canonical = "command_execution_shell_meta", "command_userinput"
		if control.CanonicalAlgorithm(alias) != canonical {
			t.Fatalf("%s is no longer an alias of %s", alias, canonical)
		}
		app, prod, window := overviewApplication(t, store, admin, "Aliases")
		reporting := storetest.AsAgentOf(t, store, app)
		ingest := func(algorithm string, count int) {
			t.Helper()
			for range count {
				if _, err := store.IngestEvent(reporting, control.SecurityEvent{
					Type: "attack", ApplicationID: app.ID, EnvironmentID: prod.ID, Severity: "low", Algorithm: algorithm, Message: "m", OccurredAt: storetest.EventTime(window.From.Add(time.Minute)),
				}); err != nil {
					t.Fatalf("ingest %s: %v", algorithm, err)
				}
			}
		}
		for i := range 12 {
			ingest(fmt.Sprintf("filler%02d", i), 3)
		}
		ingest(alias, 2)
		ingest(canonical, 2)

		overview, err := store.Overview(t.Context(), control.OverviewQuery{Scope: tenancy.All(), ApplicationID: app.ID, Window: window})
		if err != nil {
			t.Fatalf("overview: %v", err)
		}
		want := []control.KeyCount{{Key: canonical, Count: 4}}
		for i := range control.OverviewTopCount - 1 {
			want = append(want, control.KeyCount{Key: fmt.Sprintf("filler%02d", i), Count: 3})
		}
		if !reflect.DeepEqual(overview.AttacksByAlgorithm, want) {
			t.Errorf("algorithms:\nwant %+v\ngot  %+v", want, overview.AttacksByAlgorithm)
		}
		return app.ID
	})
}

// TestPostgresStoreRuleOverheadNamesOnlyVisiblePolicies checks that a policy is
// named only where the caller may see it. An agent chooses the policy id it
// reports with its telemetry, so an application can report another
// application's policy id. seed makes the store hold rule overhead of app
// attributed to each of the policy ids.
func TestPostgresStoreRuleOverheadNamesOnlyVisiblePolicies(t *testing.T) {
	store, admin := openSeededStore(t)
	stub := &observabilityStub{report: control.NewObservabilityReport()}
	store.WithEventAnalytics(stub)
	t.Cleanup(func() { store.WithEventAnalytics(nil) })
	seed := func(_ string, policyIDs []string) {
		items := make([]control.RuleOverhead, len(policyIDs))
		for i, id := range policyIDs {
			items[i] = control.RuleOverhead{Algorithm: "rule", Hook: "sql", PolicyID: id, PolicyVersion: 1}
		}
		stub.report.RuleOverhead = control.Dataset[control.RuleOverhead]{Available: true, Items: items}
	}
	ctx := t.Context()
	newApp := func(label string) control.Application {
		app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: label + " " + control.NewID("app")})
		if err != nil {
			t.Fatalf("create application: %v", err)
		}
		return app
	}
	appA, appB := newApp("A"), newApp("B")
	newPolicy := func(applicationID, name string) control.Policy {
		policy, err := store.CreatePolicy(admin.In(ctx), control.PolicyDraft{ApplicationID: applicationID, Name: name + " " + control.NewID("pol")})
		if err != nil {
			t.Fatalf("create policy: %v", err)
		}
		return policy
	}
	own, foreign, shared := newPolicy(appA.ID, "own"), newPolicy(appB.ID, "foreign"), newPolicy("", "shared")
	seed(appA.ID, []string{own.ID, foreign.ID, shared.ID})

	names := func(scope tenancy.Scope) map[string]string {
		report, err := store.Observability(ctx, control.ObservabilityQuery{Scope: scope, ApplicationID: appA.ID})
		if err != nil {
			t.Fatalf("observability: %v", err)
		}
		named := map[string]string{}
		for _, item := range report.RuleOverhead.Items {
			named[item.PolicyID] = item.PolicyName
		}
		return named
	}
	if got, want := names(tenancy.Only(appA.ID)), (map[string]string{own.ID: own.Name, foreign.ID: "", shared.ID: shared.Name}); !reflect.DeepEqual(got, want) {
		t.Errorf("an application-scoped caller: want %v, got %v", want, got)
	}
	if got, want := names(tenancy.All()), (map[string]string{own.ID: own.Name, foreign.ID: foreign.Name, shared.ID: shared.Name}); !reflect.DeepEqual(got, want) {
		t.Errorf("an installation-wide caller: want %v, got %v", want, got)
	}
}

// withOutboxCleanup removes the events of the application a scenario ingested
// when the test ends: hundreds of events would leave the shared outbox undrained
// for the tests that count on it.
func withOutboxCleanup(t *testing.T, store *Store, scenario func() (applicationID string)) {
	t.Helper()
	var applicationID string
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM alert_deliveries WHERE application_id = $1`,
			`DELETE FROM event_ingest_outbox WHERE application_id = $1`,
		} {
			if _, err := store.db.ExecContext(context.Background(), statement, applicationID); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
	applicationID = scenario()
}
