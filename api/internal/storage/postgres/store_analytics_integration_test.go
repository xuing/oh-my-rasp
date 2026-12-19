package postgres

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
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
	store, adminID := openSeededStore(t)
	policy, err := store.CreatePolicy(t.Context(), adminID, control.PolicySet{Name: "Observed " + control.NewID("pol")})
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

	query := control.ObservabilityQuery{Scope: []string{"app_a"}, ApplicationID: "app_a", EnvironmentID: "env_a", From: time.Unix(100, 0), To: time.Unix(200, 0)}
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

// overviewFixture is an application with its production environment and a
// window of two hours from which the tests below ask for an overview.
func overviewFixture(t *testing.T, store *Store, adminID string) (control.OverviewQuery, func(severity, hook, action string)) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Snapshot " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(ctx, adminID, app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		for _, statement := range []string{`DELETE FROM alert_deliveries WHERE application_id = $1`, `DELETE FROM event_ingest_outbox WHERE application_id = $1`} {
			if _, err := store.db.ExecContext(context.Background(), statement, app.ID); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
	ingest := func(severity, hook, action string) {
		t.Helper()
		if _, err := store.IngestEvent(ctx, control.SecurityEvent{Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, Severity: severity, Hook: hook,
			Message: "m", Attributes: map[string]any{"action": action}, OccurredAt: from.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	return control.OverviewQuery{ApplicationID: app.ID, Window: control.AnalyticsWindow{From: from, To: from.Add(2 * time.Hour), Bucket: control.BucketHour}}, ingest
}

func TestPostgresOverviewReadsOneSnapshot(t *testing.T) {
	store, adminID := openSeededStore(t)
	query, ingest := overviewFixture(t, store, adminID)
	ingest("high", "sql", "block")
	ingest("low", "sql", "log")

	// An attack commits after the first query: the severity and ranking
	// queries must not see it, or the response contradicts itself.
	arrived := false
	overview, err := store.overview(t.Context(), query, func(int) {
		if !arrived {
			arrived = true
			ingest("critical", "command", "block")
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
	if after, err := store.Overview(t.Context(), query); err != nil || after.Attacks.Total != 3 {
		t.Fatalf("the next overview sees the arrival: %+v %v", after.Attacks, err)
	}
}

// Classes are folded in SQL, so a flood of distinct spellings in one bucket
// costs the database a handful of rows, not one per spelling.
func TestPostgresOverviewQueriesReturnBoundedRows(t *testing.T) {
	store, adminID := openSeededStore(t)
	query, ingest := overviewFixture(t, store, adminID)
	for i := range 60 {
		ingest(fmt.Sprintf("sev%02d", i), fmt.Sprintf("hook%02d", i), fmt.Sprintf("act%02d", i))
	}
	var rowCounts []int
	overview, err := store.overview(t.Context(), query, func(rows int) { rowCounts = append(rowCounts, rows) })
	if err != nil {
		t.Fatal(err)
	}
	// Trend, severity, hooks, algorithms, errors.
	if want := []int{1, 1, control.OverviewTopCount, 0, 1}; !reflect.DeepEqual(rowCounts, want) {
		t.Fatalf("rows per query: want %v, got %v", want, rowCounts)
	}
	if overview.Attacks.Unknown != 60 || overview.AttacksBySeverity.Unknown != 60 {
		t.Fatalf("every spelling still counts: %+v %+v", overview.Attacks, overview.AttacksBySeverity)
	}
}
