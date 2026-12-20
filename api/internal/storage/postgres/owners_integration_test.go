package postgres

import (
	"reflect"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// TestPostgresStoreResourceOwnersByPrimaryKey checks that ResourceOwners maps
// each existing resource to the application that owns it, "" for an
// installation-owned policy or alert rule, and leaves out ids that do not exist
// or are of another kind.
func TestPostgresStoreResourceOwnersByPrimaryKey(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Owners " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "owner-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	event, err := store.IngestEvent(storetest.AsAgentOf(t, store, app), control.SecurityEvent{
		Type: "attack", ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, Severity: "high", Message: "owned",
	})
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	appPolicy, err := store.CreatePolicy(admin.In(ctx), control.PolicyDraft{Name: "Owners " + control.NewID("pol"), ApplicationID: app.ID})
	if err != nil {
		t.Fatalf("create application policy: %v", err)
	}
	orgPolicy, err := store.CreatePolicy(admin.In(ctx), control.PolicyDraft{Name: "Owners " + control.NewID("pol")})
	if err != nil {
		t.Fatalf("create installation policy: %v", err)
	}
	rule := control.AlertRule{Name: "Owners", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/owners"}
	orgRule, err := store.CreateAlertRule(admin.In(ctx), rule)
	if err != nil {
		t.Fatalf("create installation alert rule: %v", err)
	}
	rule.ApplicationID = app.ID
	appRule, err := store.CreateAlertRule(admin.In(ctx), rule)
	if err != nil {
		t.Fatalf("create application alert rule: %v", err)
	}

	cases := []struct {
		kind control.ResourceKind
		ids  []string
		want map[string]string
	}{
		{control.ResourceEnvironment, []string{env.ID, "env_missing", agent.ID}, map[string]string{env.ID: app.ID}},
		{control.ResourceAgent, []string{agent.ID, "agt_missing", env.ID}, map[string]string{agent.ID: app.ID}},
		{control.ResourceEvent, []string{event.ID, "evt_missing"}, map[string]string{event.ID: app.ID}},
		{control.ResourcePolicy, []string{appPolicy.ID, orgPolicy.ID, "pol_missing"}, map[string]string{appPolicy.ID: app.ID, orgPolicy.ID: ""}},
		{control.ResourceAlertRule, []string{appRule.ID, orgRule.ID, "alr_missing"}, map[string]string{appRule.ID: app.ID, orgRule.ID: ""}},
		{control.ResourceAgent, nil, map[string]string{}},
	}
	for _, tc := range cases {
		got, err := store.ResourceOwners(ctx, tc.kind, tc.ids)
		if err != nil {
			t.Fatalf("%s %v: %v", tc.kind, tc.ids, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s %v: expected %v, got %v", tc.kind, tc.ids, tc.want, got)
		}
	}
	if _, err := store.ResourceOwners(ctx, control.ResourceKind("user"), []string{admin.User.ID}); err == nil {
		t.Fatal("an unknown resource kind must be an error, not an empty answer")
	}

	// A deleted application's environments, agents and alert rules are gone;
	// its events stay resolvable in the recycle bin.
	if err := store.DeleteApplication(admin.In(ctx), app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	for _, tc := range []struct {
		kind control.ResourceKind
		ids  []string
		want map[string]string
	}{
		{control.ResourceEnvironment, []string{env.ID}, map[string]string{}},
		{control.ResourceAgent, []string{agent.ID}, map[string]string{}},
		{control.ResourceAlertRule, []string{appRule.ID, orgRule.ID}, map[string]string{orgRule.ID: ""}},
		{control.ResourceEvent, []string{event.ID}, map[string]string{event.ID: app.ID}},
	} {
		got, err := store.ResourceOwners(ctx, tc.kind, tc.ids)
		if err != nil {
			t.Fatalf("%s %v after delete: %v", tc.kind, tc.ids, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s %v after delete: expected %v, got %v", tc.kind, tc.ids, tc.want, got)
		}
	}
}
