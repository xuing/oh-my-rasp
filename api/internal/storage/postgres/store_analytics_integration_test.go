package postgres

import (
	"context"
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
