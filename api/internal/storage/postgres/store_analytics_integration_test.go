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
