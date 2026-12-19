package storetest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// AlertScenarios are the alert rule and delivery scenarios every store passes.
var AlertScenarios = map[string]func(*testing.T, control.Store, string){
	"rules of a deleted application are absent":               AlertRulesOfDeletedApplicationsAreAbsent,
	"deleting a rule keeps its history":                       AlertRuleDeleteKeepsHistory,
	"disabling a rule cancels queued deliveries":              DisablingAnAlertRuleCancelsQueuedDeliveries,
	"deliveries filter and page":                              AlertDeliveriesFilterAndPage,
	"organization rules are read-only to scoped callers":      AlertRulesOfTheOrganizationAreReadOnlyToScopedCallers,
	"the contract's event types and severities are saved":     AlertRulesStoreWhatTheContractAllows,
	"dispatch refuses what cancellation took":                 AlertDispatchRefusesWhatCancellationTook,
	"a disabled rule's retry is cancelled, not sent":          AlertRetryOfADisabledRuleIsCancelledNotSent,
	"dispatch refuses a claim that expired":                   AlertDispatchRefusesAClaimThatExpired,
	"a rule changed before ingest queues nothing":             AlertRuleChangedBeforeIngestQueuesNothing,
	"the last delivery shows only what the caller sees":       AlertLastDeliveryShowsOnlyWhatTheCallerMaySee,
	"an ingest after its application's delete queues nothing": AlertIngestAfterItsApplicationWasDeletedQueuesNothing,
}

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

func (f alertFixture) fire(severity string) { f.fireHook("sql", severity) }

// fireHook ingests one attack event; deliveries of successive events are
// created in order, which the claim order and "newest first" lists rely on.
func (f alertFixture) fireHook(hook string, severity string) {
	f.t.Helper()
	if _, err := f.store.IngestEvent(f.t.Context(), f.event(hook, severity)); err != nil {
		f.t.Fatalf("ingest event: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
}

// fireBatch ingests one attack event through the batch endpoint's path.
func (f alertFixture) fireBatch(hook string, severity string) {
	f.t.Helper()
	event := f.event(hook, severity)
	event.ID = control.NewID("client")
	if result, err := f.store.IngestEventsBatch(f.t.Context(), []control.SecurityEvent{event}); err != nil || result.Accepted != 1 {
		f.t.Fatalf("ingest batch: %+v %v", result, err)
	}
	time.Sleep(2 * time.Millisecond)
}

func (f alertFixture) event(hook string, severity string) control.SecurityEvent {
	return control.SecurityEvent{Type: "attack", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID, Hook: hook, Severity: severity, Message: "probe"}
}

func (f alertFixture) disable(ruleID string) {
	f.t.Helper()
	disabled := false
	if _, err := f.store.UpdateAlertRule(f.t.Context(), f.actor, ruleID, control.AlertRulePatch{Enabled: &disabled}); err != nil {
		f.t.Fatalf("disable rule: %v", err)
	}
}

func (f alertFixture) delivery(ruleID string) control.AlertDelivery {
	f.t.Helper()
	deliveries := f.deliveries(control.AlertDeliveryQuery{RuleID: ruleID})
	if len(deliveries) != 1 {
		f.t.Fatalf("expected one delivery of rule %s, got %s", ruleID, brief(deliveries))
	}
	return deliveries[0]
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

// claimAs claims every claimable delivery for one worker, the way a worker's
// tick does.
func claimAs(t *testing.T, store control.Store, worker string, leaseTTL time.Duration) map[string]control.AlertDelivery {
	t.Helper()
	claimed, err := store.ClaimAlertDeliveries(t.Context(), worker, 500, leaseTTL)
	if err != nil {
		t.Fatalf("claim as %s: %v", worker, err)
	}
	byID := map[string]control.AlertDelivery{}
	for _, delivery := range claimed {
		byID[delivery.ID] = delivery
	}
	return byID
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
	if cancelled := statuses["cancelled"]; cancelled.ID == "" || cancelled.LastError != "" {
		t.Fatalf("the queued one must be cancelled, without an English reason: %s", brief(history))
	}
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}) {
		if delivery.RuleApplicationID != f.app.ID {
			t.Fatalf("a delivery names the application of the rule that owns it, deleted rule included: %#v", delivery)
		}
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
	if updated.LastDelivery == nil || updated.LastDelivery.Status != "cancelled" {
		t.Fatalf("the rule's last delivery must show the cancellation: %#v", updated.LastDelivery)
	}
	f.fire("high")
	for _, delivery := range f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID}) {
		switch delivery.AlertRuleID {
		case rule.ID:
			if delivery.Status != "cancelled" || delivery.LastError != "" {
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
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID, Status: "cancelled"}); len(got) != 1 {
		t.Fatalf("the status filter finds cancelled deliveries: %s", brief(got))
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
		for _, severity := range []string{"critical", "high", "medium", "low"} {
			rule, err := store.CreateAlertRule(ctx, actorID, control.AlertRule{
				ApplicationID: f.app.ID, Name: eventType + "/" + severity, EventType: eventType, Severity: severity, Target: "https://hooks.example.test/a",
			})
			if err != nil || rule.EventType != eventType || rule.Severity != severity || rule.Condition != "true" {
				t.Fatalf("%s/%s: %#v %v", eventType, severity, rule, err)
			}
		}
	}
	rule := f.rule(f.app.ID, "Patched", "hook == sql && severity at_least high")
	description, severity := "pages the on-call", "low"
	updated, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{Description: &description, Severity: &severity})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if updated.Name != "Patched" || updated.Description != description || updated.Severity != "low" || updated.Condition != rule.Condition || updated.Target != rule.Target || !updated.Enabled {
		t.Fatalf("members the patch leaves out must stay: %#v", updated)
	}
	if updated.UpdatedAt.Before(rule.UpdatedAt) {
		t.Fatalf("updated_at must not go back: %#v", updated)
	}
	if _, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("an empty patch is invalid, got %v", err)
	}
	info := "info"
	if _, err := store.UpdateAlertRule(ctx, actorID, rule.ID, control.AlertRulePatch{Severity: &info}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("info is not a notification label, got %v", err)
	}
	if _, err := store.CreateAlertRule(ctx, actorID, control.AlertRule{ApplicationID: f.app.ID, Name: "info", EventType: "attack", Severity: "info", Target: "https://hooks.example.test/a"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a created rule's severity is a notification label too, got %v", err)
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
	var seen int
	for _, listedRule := range listed {
		if listedRule.ID != rule.ID {
			continue
		}
		if seen++; listedRule.LastDelivery == nil || listedRule.LastDelivery.Status != "queued" {
			t.Fatalf("a rule that fired shows its last delivery: %#v", listedRule)
		}
	}
	if seen != 1 {
		t.Fatalf("the patched rule must be listed once, found %d times in %v", seen, ruleIDs(listed))
	}
}

// AlertDispatchRefusesWhatCancellationTook checks that a worker which claimed
// several deliveries may send one only while it is still queued: a delivery
// cancelled after the claim refuses the send and every completion, a delivery
// being sent is left to finish, and a send cannot begin twice.
func AlertDispatchRefusesWhatCancellationTook(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	first := f.rule(f.app.ID, "First", "hook == first")
	second := f.rule(f.app.ID, "Second", "hook == second")
	f.fireHook("first", "high")
	f.fireHook("second", "high")
	claimed := claimAs(t, store, "worker-a", 30*time.Second)
	firstID, secondID := f.delivery(first.ID).ID, f.delivery(second.ID).ID
	if len(claimed) != 2 {
		t.Fatalf("the worker claims both deliveries, got %d", len(claimed))
	}

	if err := store.BeginAlertDispatch(ctx, "worker-a", firstID); err != nil {
		t.Fatalf("the first delivery is queued under the claim: %v", err)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", firstID); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a send cannot begin twice, got %v", err)
	}
	if err := store.DeleteAlertRule(ctx, actorID, second.ID); err != nil {
		t.Fatalf("delete the second rule while the first is being sent: %v", err)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", secondID); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a cancelled delivery must not be sent, got %v", err)
	}
	for _, status := range []string{"delivered", "queued"} {
		if _, err := store.CompleteAlertDelivery(ctx, "worker-a", secondID, status, "", nil, nil); !errors.Is(err, control.ErrLeaseLost) {
			t.Fatalf("completing a cancelled delivery as %s must lose the lease, got %v", status, err)
		}
	}
	if err := store.BeginAlertDispatch(ctx, "worker-b", firstID); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("another worker cannot begin a send it did not claim, got %v", err)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", "adl_missing"); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("a missing delivery must not be sent, got %v", err)
	}

	// Cancellation leaves a delivery that is being sent alone, so it records what happened.
	f.disable(first.ID)
	if got := f.delivery(first.ID); got.Status != "queued" {
		t.Fatalf("a delivery being sent must survive the cancellation, got %s", got.Status)
	}
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", firstID, "delivered", "", nil, nil); err != nil {
		t.Fatalf("the send completes and records its outcome: %v", err)
	}
	if got, cancelled := f.delivery(first.ID), f.delivery(second.ID); got.Status != "delivered" || cancelled.Status != "cancelled" {
		t.Fatalf("expected delivered and cancelled, got %s", brief([]control.AlertDelivery{got, cancelled}))
	}
}

// AlertRetryOfADisabledRuleIsCancelledNotSent checks the send that was in
// flight when its rule was disabled: if it fails and would be retried, the
// next claim cancels the retry instead of taking it.
func AlertRetryOfADisabledRuleIsCancelledNotSent(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	rule := f.rule(f.app.ID, "Flaky", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	claimAs(t, store, "worker-a", 30*time.Second)
	if err := store.BeginAlertDispatch(ctx, "worker-a", id); err != nil {
		t.Fatalf("begin: %v", err)
	}
	f.disable(rule.ID)
	retryAt := time.Now().Add(-time.Second)
	if _, err := store.CompleteAlertDelivery(ctx, "worker-a", id, "queued", "the target did not answer in time", nil, &retryAt); err != nil {
		t.Fatalf("complete as a retry: %v", err)
	}
	if got := f.delivery(rule.ID); got.Status != "queued" {
		t.Fatalf("the retry is queued until the next claim, got %s", got.Status)
	}
	if claimed := claimAs(t, store, "worker-b", 30*time.Second); len(claimed) != 0 {
		t.Fatalf("a disabled rule's retry must not be claimed, got %d", len(claimed))
	}
	if got := f.delivery(rule.ID); got.Status != "cancelled" || got.LastError != "the target did not answer in time" {
		t.Fatalf("the retry is cancelled and keeps the real error, got %#v", got)
	}
}

// AlertDispatchRefusesAClaimThatExpired checks that the worker holding a stale
// copy of a delivery cannot send it: its lease ran out, and once another worker
// reclaimed the delivery, the claim token no longer matches either.
func AlertDispatchRefusesAClaimThatExpired(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	rule := f.rule(f.app.ID, "Reclaimed", "true")
	f.fire("high")
	id := f.delivery(rule.ID).ID
	claimAs(t, store, "worker-a", 40*time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	if err := store.BeginAlertDispatch(ctx, "worker-a", id); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("an expired lease must not begin a send, got %v", err)
	}
	if got := claimAs(t, store, "worker-b", 30*time.Second); len(got) != 1 {
		t.Fatalf("the delivery is reclaimed, got %d", len(got))
	}
	if err := store.BeginAlertDispatch(ctx, "worker-a", id); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("the first worker's claim is gone, got %v", err)
	}
	if err := store.BeginAlertDispatch(ctx, "worker-b", id); err != nil {
		t.Fatalf("the new owner may send: %v", err)
	}
}

// AlertRuleChangedBeforeIngestQueuesNothing checks that an event ingested after
// a rule was disabled or deleted queues nothing for it, through both ingest
// paths, and that an event ingested before is cancelled with the rule.
func AlertRuleChangedBeforeIngestQueuesNothing(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	disabled := f.rule(f.app.ID, "Disabled first", "true")
	deleted := f.rule(f.app.ID, "Deleted first", "true")
	live := f.rule(f.app.ID, "Cancelled later", "true")
	f.disable(disabled.ID)
	if err := store.DeleteAlertRule(ctx, actorID, deleted.ID); err != nil {
		t.Fatal(err)
	}
	f.fire("high")
	f.fireBatch("sql", "high")
	for _, rule := range []control.AlertRule{disabled, deleted} {
		if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 0 {
			t.Fatalf("%s must queue nothing: %s", rule.Name, brief(got))
		}
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: live.ID, Status: "queued"}); len(got) != 2 {
		t.Fatalf("the live rule queues one delivery per ingest path: %s", brief(got))
	}
	f.disable(live.ID)
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: live.ID, Status: "cancelled"}); len(got) != 2 {
		t.Fatalf("disabling cancels what both paths queued: %s", brief(f.deliveries(control.AlertDeliveryQuery{RuleID: live.ID})))
	}
}

// AlertLastDeliveryShowsOnlyWhatTheCallerMaySee checks that an organization-wide
// rule's last delivery is the newest one the caller may see: within its scope,
// within the application filter and within live applications.
func AlertLastDeliveryShowsOnlyWhatTheCallerMaySee(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	a := newAlertFixture(t, store, actorID)
	b := newAlertFixture(t, store, actorID)
	c := newAlertFixture(t, store, actorID)
	rule := a.rule("", "Everywhere", "true")
	a.fire("high")
	aDelivery := a.delivery(rule.ID)
	markDelivered(t, store, aDelivery.ID)
	b.fire("high")

	last := func(ctx context.Context, applicationID string) *control.AlertRuleLastDelivery {
		t.Helper()
		got, err := store.GetAlertRule(ctx, rule.ID)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		query := control.AlertRuleQuery{Scope: tenancy.FromContext(ctx), ApplicationID: applicationID}
		listed, err := store.ListAlertRules(ctx, query)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		for _, candidate := range listed {
			if candidate.ID == rule.ID {
				if applicationID == "" && fmt.Sprint(candidate.LastDelivery) != fmt.Sprint(got.LastDelivery) {
					t.Fatalf("the list and the detail disagree: %v and %v", candidate.LastDelivery, got.LastDelivery)
				}
				return candidate.LastDelivery
			}
		}
		t.Fatalf("the organization rule is missing from the list")
		return nil
	}
	if got := last(ctx, ""); got == nil || got.Status != "queued" {
		t.Fatalf("an unrestricted caller sees the newest delivery, of application b: %v", got)
	}
	if got := last(tenancy.WithScope(ctx, tenancy.Scope{a.app.ID}), ""); got == nil || got.Status != "delivered" || !got.At.Equal(aDelivery.CreatedAt) {
		t.Fatalf("a caller limited to application a must not see application b's delivery: %v", got)
	}
	if got := last(tenancy.WithScope(ctx, tenancy.Scope{c.app.ID}), ""); got != nil {
		t.Fatalf("a caller limited to an application the rule never fired for sees no delivery: %v", got)
	}
	if got := last(ctx, a.app.ID); got == nil || got.Status != "delivered" {
		t.Fatalf("the application filter narrows the last delivery too: %v", got)
	}
	if err := store.DeleteApplication(ctx, actorID, b.app.ID); err != nil {
		t.Fatal(err)
	}
	if got := last(ctx, ""); got == nil || got.Status != "delivered" {
		t.Fatalf("a deleted application's delivery is no longer the last: %v", got)
	}
}

// AlertIngestAfterItsApplicationWasDeletedQueuesNothing checks an ingest that
// was authorized before its application was deleted and runs after: through
// either ingest path, it queues nothing anyone can read, and the organization
// rule's last delivery stays the one before.
func AlertIngestAfterItsApplicationWasDeletedQueuesNothing(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	rule := f.rule("", "Everywhere", "true")
	f.fire("high")
	before := f.delivery(rule.ID)
	markDelivered(t, store, before.ID)
	if err := store.DeleteApplication(ctx, actorID, f.app.ID); err != nil {
		t.Fatal(err)
	}
	f.fire("high")
	f.fireBatch("sql", "high")
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 0 {
		t.Fatalf("deliveries of a deleted application are not listed: %s", brief(got))
	}
	if got, err := store.GetAlertRule(ctx, rule.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("the rule's last delivery is not one of a deleted application: %v %v", got.LastDelivery, err)
	}
}

// AlertCancelledDeliveryIsNeverSent runs the delivery worker, through process,
// against a webhook that stalls: while it is blocked on the first target, the
// rule of a delivery it claimed in the same batch is deleted, and that target
// must receive nothing.
func AlertCancelledDeliveryIsNeverSent(t *testing.T, store control.Store, actorID string, process func(context.Context) (int, error)) {
	t.Helper()
	ctx := t.Context()
	f := newAlertFixture(t, store, actorID)
	var firstHits, secondHits atomic.Int32
	reached, release := make(chan struct{}), make(chan struct{})
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if firstHits.Add(1) == 1 {
			close(reached)
		}
		<-release
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { secondHits.Add(1) }))
	defer second.Close()
	rules := map[string]control.AlertRule{}
	for name, server := range map[string]*httptest.Server{"first": first, "second": second} {
		rule, err := store.CreateAlertRule(ctx, actorID, control.AlertRule{
			ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Condition: "hook == " + name, Target: server.URL,
		})
		if err != nil {
			t.Fatal(err)
		}
		rules[name] = rule
	}
	f.fireHook("first", "high")
	f.fireHook("second", "high")

	processed := make(chan int, 1)
	go func() {
		n, err := process(ctx)
		if err != nil {
			t.Errorf("process: %v", err)
		}
		processed <- n
	}()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the worker never reached the first webhook")
	}
	if err := store.DeleteAlertRule(ctx, actorID, rules["second"].ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	close(release)
	if n := <-processed; n != 1 {
		t.Fatalf("the worker completes the one delivery it sent, got %d", n)
	}
	if hits := secondHits.Load(); hits != 0 {
		t.Fatalf("a cancelled delivery's target received %d requests", hits)
	}
	if got := f.delivery(rules["first"].ID); got.Status != "delivered" {
		t.Fatalf("the first delivery was sent: %s", brief([]control.AlertDelivery{got}))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{ApplicationID: f.app.ID, Status: "cancelled"}); len(got) != 1 || got[0].AlertRuleName != "second" {
		t.Fatalf("the second delivery is cancelled: %s", brief(got))
	}
}
