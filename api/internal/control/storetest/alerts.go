package storetest

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// alertFixture is an application with an environment and an agent, from which
// events fire alert rules.
type alertFixture struct {
	t     *testing.T
	store control.Store
	actor string
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newAlertFixture(t *testing.T, store control.Store, actorID string) alertFixture {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Alerts " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "alerts-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	return alertFixture{t: t, store: store, actor: actorID, app: app, env: env, agent: agent}
}

func (f alertFixture) rule(applicationID string, name string, condition string) control.AlertRule {
	f.t.Helper()
	rule, err := f.store.CreateAlertRule(f.t.Context(), f.actor, control.AlertRule{
		ApplicationID: applicationID, Name: name, Enabled: true, EventType: "attack", Severity: "high",
		Condition: condition, Target: "https://hooks.example.test/" + control.NewID("hook"),
	})
	if err != nil {
		f.t.Fatalf("create rule %q: %v", name, err)
	}
	return rule
}

func (f alertFixture) fire(severity string) {
	f.t.Helper()
	if _, err := f.store.IngestEvent(f.t.Context(), control.SecurityEvent{
		Type: "attack", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID, Hook: "sql", Severity: severity, Message: "probe",
	}); err != nil {
		f.t.Fatalf("ingest event: %v", err)
	}
}

func (f alertFixture) deliveries(query control.AlertDeliveryQuery) []control.AlertDelivery {
	f.t.Helper()
	deliveries, err := f.store.ListAlertDeliveries(f.t.Context(), query)
	if err != nil {
		f.t.Fatalf("list deliveries: %v", err)
	}
	return deliveries
}

// brief renders deliveries for failure messages: the shared integration
// database holds other tests' deliveries, and a full dump buries the point.
func brief(deliveries []control.AlertDelivery) string {
	parts := make([]string, len(deliveries))
	for i, d := range deliveries {
		parts[i] = d.AlertRuleName + "/" + d.Status + "/" + d.AlertRuleID
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// markDelivered sends a delivery the way the worker does: claim, then complete.
func markDelivered(t *testing.T, store control.Store, deliveryID string) {
	t.Helper()
	for _, claimed := range mustClaim(t, store) {
		if claimed.ID == deliveryID {
			if _, err := store.CompleteAlertDelivery(t.Context(), "storetest", deliveryID, "delivered", "", nil, nil); err != nil {
				t.Fatalf("complete: %v", err)
			}
			return
		}
	}
	t.Fatalf("delivery %s was not claimable", deliveryID)
}

func mustClaim(t *testing.T, store control.Store) []control.AlertDelivery {
	t.Helper()
	claimed, err := store.ClaimAlertDeliveries(t.Context(), "storetest", 500, time.Second)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	return claimed
}

func ruleIDs(rules []control.AlertRule) []string {
	ids := make([]string, len(rules))
	for i, rule := range rules {
		ids[i] = rule.ID
	}
	return ids
}

// AlertRulesOfDeletedApplicationsAreAbsent checks that rules and deliveries
// owned by a deleted application drop out of every read, while the
// organization's own rules stay.
func AlertRulesOfDeletedApplicationsAreAbsent(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	appRule := f.rule(f.app.ID, "App rule", "true")
	orgRule := f.rule("", "Org rule", "true")
	f.fire("high")
	if len(f.deliveries(control.AlertDeliveryQuery{RuleID: appRule.ID})) != 1 || len(f.deliveries(control.AlertDeliveryQuery{RuleID: orgRule.ID, ApplicationID: f.app.ID})) != 1 {
		t.Fatalf("expected both rules to fire before the delete")
	}
	if err := store.DeleteApplication(ctx, actorID, f.app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	rules, err := store.ListAlertRules(ctx)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if slices.Contains(ruleIDs(rules), appRule.ID) || !slices.Contains(ruleIDs(rules), orgRule.ID) {
		t.Fatalf("expected only the organization rule among %v", ruleIDs(rules))
	}
	if _, err := store.GetAlertRule(ctx, appRule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected the deleted application's rule to be missing, got %v", err)
	}
	if _, err := store.GetAlertRule(ctx, orgRule.ID); err != nil {
		t.Fatalf("organization rule must remain: %v", err)
	}
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{}) {
		if delivery.ApplicationID == f.app.ID {
			t.Fatalf("the unfiltered list still holds a delivery of the deleted application: %s", brief([]control.AlertDelivery{delivery}))
		}
	}
	for _, query := range []control.AlertDeliveryQuery{{ApplicationID: f.app.ID}, {RuleID: appRule.ID}} {
		if got := f.deliveries(query); len(got) != 0 {
			t.Fatalf("expected no deliveries of the deleted application for %+v, got %s", query, brief(got))
		}
	}
}

// AlertRuleDeleteKeepsHistory checks that deleting a rule hides it, stops it
// firing, cancels what was queued and leaves past deliveries listed under the
// rule's name.
func AlertRuleDeleteKeepsHistory(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	rule := f.rule(f.app.ID, "Doomed", "true")
	f.fire("high")
	f.fire("high")
	sent := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})[0]
	markDelivered(t, store, sent.ID)
	if err := store.DeleteAlertRule(ctx, actorID, rule.ID); err != nil {
		t.Fatalf("delete rule: %v", err)
	}
	if err := store.DeleteAlertRule(ctx, actorID, rule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting twice must answer not found, got %v", err)
	}
	if _, err := store.GetAlertRule(ctx, rule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected a deleted rule to be missing, got %v", err)
	}
	if rules, _ := store.ListAlertRules(ctx); slices.Contains(ruleIDs(rules), rule.ID) {
		t.Fatalf("a deleted rule is still listed")
	}
	if owners, _ := store.ResourceOwners(ctx, control.ResourceAlertRule, []string{rule.ID}); len(owners) != 0 {
		t.Fatalf("a deleted rule must not resolve for authorization, got %v", owners)
	}
	f.fire("high")
	history := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})
	if len(history) != 2 {
		t.Fatalf("a deleted rule must not fire again, and its history stays: %s", brief(history))
	}
	if listed := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}); !slices.ContainsFunc(listed, func(d control.AlertDelivery) bool { return d.ID == sent.ID }) {
		t.Fatalf("history must also list without a rule filter")
	}
	statuses := map[string]control.AlertDelivery{}
	for _, delivery := range history {
		if delivery.AlertRuleID != "" || delivery.AlertRuleName != "Doomed" || delivery.Target != rule.Target {
			t.Fatalf("history must name the rule but not link it: %s", brief(history))
		}
		statuses[delivery.Status] = delivery
	}
	if statuses["delivered"].ID != sent.ID {
		t.Fatalf("the delivered one must stay delivered: %s", brief(history))
	}
	if cancelled := statuses["failed"]; cancelled.LastError != control.AlertDeliveryCancelledDeleted {
		t.Fatalf("the queued one must be cancelled with a reason: %s", brief(history))
	}
	for _, claimed := range mustClaim(t, store) {
		if claimed.AlertRuleName == "Doomed" {
			t.Fatalf("nothing of the deleted rule may be left to send")
		}
	}
}

// DisablingAnAlertRuleCancelsQueuedDeliveries checks that a disabled rule's
// queued deliveries fail with a reason and the rule stays quiet afterwards.
func DisablingAnAlertRuleCancelsQueuedDeliveries(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	rule := f.rule(f.app.ID, "Pausable", "true")
	other := f.rule(f.app.ID, "Unrelated", "true")
	f.fire("high")
	disabled := false
	updated, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{Enabled: &disabled})
	if err != nil || updated.Enabled {
		t.Fatalf("disable: %#v %v", updated, err)
	}
	if updated.LastDelivery == nil || updated.LastDelivery.Status != "failed" {
		t.Fatalf("the rule's last delivery must show the cancellation: %#v", updated.LastDelivery)
	}
	f.fire("high")
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}) {
		switch delivery.AlertRuleID {
		case rule.ID:
			if delivery.Status != "failed" || delivery.LastError != control.AlertDeliveryCancelledDisabled {
				t.Fatalf("expected a cancelled delivery, got %#v", delivery)
			}
		case other.ID:
			if delivery.Status != "queued" {
				t.Fatalf("another rule's deliveries must stay queued, got %#v", delivery)
			}
		}
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 {
		t.Fatalf("a disabled rule must not fire: %s", brief(got))
	}
	enabled := true
	if _, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID, Status: "queued"}); len(got) != 0 {
		t.Fatalf("enabling must not revive cancelled deliveries: %s", brief(got))
	}
}

// AlertDeliveriesFilterAndPage checks the filters and the keyset paging of
// the delivery list.
func AlertDeliveriesFilterAndPage(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	f := newAlertFixture(t, store, actorID)
	first := f.rule(f.app.ID, "First", "true")
	second := f.rule(f.app.ID, "Second", "severity == critical")
	for i := 0; i < 3; i++ {
		f.fire("critical")
	}
	f.fire("low")
	all := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID})
	if got := len(f.deliveries(control.AlertDeliveryQuery{RuleID: first.ID})) + len(f.deliveries(control.AlertDeliveryQuery{RuleID: second.ID})); got != 7 {
		t.Fatalf("expected 7 deliveries (3 critical for both rules, 1 low for one), got %d", got)
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].CreatedAt.Before(all[i].CreatedAt) {
			t.Fatalf("deliveries must be newest first: %#v", all)
		}
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: second.ID}); len(got) != 3 {
		t.Fatalf("rule filter: expected 3, got %d", len(got))
	}
	sent := f.deliveries(control.AlertDeliveryQuery{RuleID: first.ID})[0]
	markDelivered(t, store, sent.ID)
	if got := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID, Status: "delivered"}); len(got) != 1 || got[0].ID != sent.ID {
		t.Fatalf("status filter: %s", brief(got))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: first.ID, Status: "queued"}); len(got) != 3 {
		t.Fatalf("rule and status filters: %s", brief(got))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{Scope: tenancy.Scope{"app_elsewhere"}}); len(got) != 0 {
		t.Fatalf("scope must hide other applications' deliveries: %s", brief(got))
	}

	var paged []string
	query := control.AlertDeliveryQuery{ApplicationID: f.app.ID, Limit: 3}
	for pages := 0; pages < 100; pages++ {
		page := f.deliveries(query)
		for _, delivery := range page {
			paged = append(paged, delivery.ID)
		}
		if len(page) < query.Limit {
			break
		}
		last := page[len(page)-1]
		query.After = &control.AlertDeliveryPosition{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	want := make([]string, len(all))
	for i, delivery := range all {
		want[i] = delivery.ID
	}
	if strings.Join(paged, ",") != strings.Join(want, ",") {
		t.Fatalf("paging must walk the whole list once in order:\n got %v\nwant %v", paged, want)
	}
}

// AlertRulesOfTheOrganizationAreReadOnlyToScopedCallers checks that a caller
// limited to some applications reads organization-wide rules and those of its
// own applications, changes only the latter, and never sees other applications'.
func AlertRulesOfTheOrganizationAreReadOnlyToScopedCallers(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	other := newAlertFixture(t, store, actorID)
	orgRule := f.rule("", "Everyone", "true")
	ownRule := f.rule(f.app.ID, "Own", "true")
	foreignRule := f.rule(other.app.ID, "Foreign", "true")
	scoped := tenancy.WithScope(ctx, tenancy.Scope{f.app.ID})

	rules, err := store.ListAlertRules(scoped, control.AlertRuleQuery{Scope: tenancy.Scope{f.app.ID}})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	ids := ruleIDs(rules)
	if !slices.Contains(ids, orgRule.ID) || !slices.Contains(ids, ownRule.ID) || slices.Contains(ids, foreignRule.ID) {
		t.Fatalf("a scoped list holds organization and own rules only, got %v", ids)
	}
	for _, id := range []string{orgRule.ID, ownRule.ID} {
		if _, err := store.GetAlertRule(scoped, id); err != nil {
			t.Fatalf("get %s: %v", id, err)
		}
	}
	if _, err := store.GetAlertRule(scoped, foreignRule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("another application's rule must be hidden, got %v", err)
	}
	name := "Renamed"
	if _, err := store.UpdateAlertRule(scoped, actorID, orgRule.ID, control.AlertRulePatch{Name: &name}); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("an organization rule is read-only to a scoped caller, got %v", err)
	}
	if err := store.DeleteAlertRule(scoped, actorID, orgRule.ID); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("an organization rule cannot be deleted by a scoped caller, got %v", err)
	}
	if _, err := store.CreateAlertRule(scoped, actorID, control.AlertRule{Name: "New", EventType: "attack", Severity: "low", Target: "https://hooks.example.test/x"}); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("a scoped caller cannot create an organization rule, got %v", err)
	}
	if _, err := store.UpdateAlertRule(scoped, actorID, ownRule.ID, control.AlertRulePatch{Name: &name}); err != nil {
		t.Fatalf("own rule is editable: %v", err)
	}
	if _, err := store.GetAlertRule(ctx, orgRule.ID); err != nil {
		t.Fatalf("an unscoped caller still changes it: %v", err)
	}
	if _, err := store.UpdateAlertRule(ctx, actorID, orgRule.ID, control.AlertRulePatch{Name: &name}); err != nil {
		t.Fatalf("an unscoped caller changes organization rules: %v", err)
	}
}

// AlertRulesStoreWhatTheContractAllows checks every event type and severity
// the contract names, the patch semantics and the last-delivery summary.
func AlertRulesStoreWhatTheContractAllows(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	for _, eventType := range []string{"attack", "hook", "performance", "crash", "error", "dependency"} {
		for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
			rule, err := store.CreateAlertRule(ctx, actorID, control.AlertRule{
				ApplicationID: f.app.ID, Name: eventType + "/" + severity, EventType: eventType, Severity: severity, Target: "https://hooks.example.test/a",
			})
			if err != nil || rule.EventType != eventType || rule.Severity != severity || rule.Condition != "true" {
				t.Fatalf("%s/%s: %#v %v", eventType, severity, rule, err)
			}
		}
	}
	rule := f.rule(f.app.ID, "Patched", "hook == sql && severity at_least high")
	description, severity := "pages the on-call", "info"
	updated, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{Description: &description, Severity: &severity})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if updated.Name != "Patched" || updated.Description != description || updated.Severity != "info" || updated.Condition != rule.Condition || updated.Target != rule.Target || !updated.Enabled {
		t.Fatalf("members the patch leaves out must stay: %#v", updated)
	}
	if updated.UpdatedAt.Before(rule.UpdatedAt) {
		t.Fatalf("updated_at must not go back: %#v", updated)
	}
	if _, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("an empty patch is invalid, got %v", err)
	}
	badTarget := "ftp://hooks.example.test"
	if _, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{Target: &badTarget}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a patched target is validated, got %v", err)
	}
	if _, err := store.UpdateAlertRule(ctx, actorID, "alr_missing", control.AlertRulePatch{Name: &description}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("a missing rule is not found, got %v", err)
	}
	if _, err := store.CreateAlertRule(ctx, actorID, control.AlertRule{ApplicationID: "app_missing", Name: "x", EventType: "attack", Severity: "low", Target: "https://hooks.example.test/x"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a rule of a missing application is invalid input, got %v", err)
	}
	if got, err := store.GetAlertRule(ctx, rule.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("a rule that never fired has no last delivery: %#v %v", got, err)
	}
	f.fire("critical")
	listed, err := store.ListAlertRules(ctx, control.AlertRuleQuery{ApplicationID: f.app.ID})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, listedRule := range listed {
		if listedRule.ID == rule.ID && (listedRule.LastDelivery == nil || listedRule.LastDelivery.Status != "queued") {
			t.Fatalf("a rule that fired shows its last delivery: %#v", listedRule)
		}
	}
}
