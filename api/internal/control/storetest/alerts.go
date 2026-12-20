package storetest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// AlertHarness is a store under test, the administrator who acts on it, and a
// way to move the store's clock, so leases and retry delays run out without
// the test waiting for them.
type AlertHarness struct {
	Store control.Store
	Admin Actor
	// Elapse lets d pass for every lease and retry delay the store holds.
	Elapse func(t *testing.T, d time.Duration)
	// StoredDeliveries counts the deliveries the store holds for the
	// application, those no read shows included.
	StoredDeliveries func(t *testing.T, applicationID string) int
	// StoreEarlierRule stores an enabled rule as an earlier version did, its
	// condition unchecked, and returns its ID.
	StoreEarlierRule func(t *testing.T, rule control.AlertRule) string
}

// AlertScenarios are the alert rule and delivery scenarios every store passes.
var AlertScenarios = map[string]func(*testing.T, AlertHarness){
	"rules of a deleted application are absent":                 AlertRulesOfDeletedApplicationsAreAbsent,
	"deleting a rule keeps its history":                         AlertRuleDeleteKeepsHistory,
	"an earlier version's condition stays legacy":               AlertConditionOfAnEarlierVersionStaysLegacy,
	"disabling a rule cancels queued deliveries":                DisablingAnAlertRuleCancelsQueuedDeliveries,
	"deliveries filter and page":                                AlertDeliveriesFilterAndPage,
	"installation rules are read-only to scoped callers":        AlertRulesOfTheInstallationAreReadOnlyToScopedCallers,
	"the contract's event types and severities are saved":       AlertRulesStoreWhatTheContractAllows,
	"a rule changed before ingest queues nothing":               AlertRuleChangedBeforeIngestQueuesNothing,
	"the last delivery shows only what the caller sees":         AlertLastDeliveryShowsOnlyWhatTheCallerMaySee,
	"an ingest after its application's delete queues nothing":   AlertIngestAfterItsApplicationWasDeletedQueuesNothing,
	"a send claimed before its application's delete is refused": AlertSendClaimedBeforeItsApplicationWasDeletedIsRefused,
	"a claim hands out the oldest first":                        AlertClaimHandsOutTheOldestFirst,
	"a completion records the worker's error as sanitized":      AlertCompletionRecordsTheWorkersErrorAsSanitized,
	"cleaning one application keeps another's deliveries":       AlertCleanupOfOneApplicationKeepsAnothersDeliveries,
	"a send in flight when its application is deleted finishes": AlertSendInFlightWhenItsApplicationIsDeletedFinishes,
	"a purged event's deliveries go with it":                    AlertDeliveriesGoWithTheirPurgedEvent,

	"dispatch refuses what cancellation took":                        AlertDispatchRefusesWhatCancellationTook,
	"a claim holds until its lease runs out":                         AlertClaimHoldsUntilItsLeaseRunsOut,
	"dispatch extends the lease over the send":                       AlertDispatchExtendsTheLeaseOverTheSend,
	"a retry waits on the store's clock":                             AlertRetryWaitsOnTheStoreClock,
	"a send that fails after its activation ended is cancelled":      AlertSendThatFailsAfterItsActivationEndedIsCancelled,
	"a worker failure after a disable ends cancelled":                AlertWorkerFailureAfterADisableEndsCancelled,
	"a send lost during a disable is not repeated after re-enabling": AlertSendLostDuringADisableIsNotRepeatedAfterReenabling,
	"the worker never sends what was cancelled while it was sending": AlertCancelledDeliveryIsNeverSent,
	"deliveries are copied out of the store":                         AlertDeliveriesAreCopiedOutOfTheStore,
}

// alertFixture is an application with an environment and an agent, from which
// events fire alert rules.
type alertFixture struct {
	t     *testing.T
	store control.Store
	actor Actor
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newAlertFixture(t *testing.T, h AlertHarness) alertFixture {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Alerts " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "alerts-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	return alertFixture{t: t, store: store, actor: admin, app: app, env: env, agent: agent}
}

func (f alertFixture) rule(applicationID string, name string, condition string) control.AlertRule {
	f.t.Helper()
	rule, err := f.store.CreateAlertRule(f.actor.In(f.t.Context()), control.AlertRule{
		ApplicationID: applicationID, Name: name, Enabled: true, EventType: "attack", Severity: "high",
		Condition: condition, Target: "https://hooks.example.test/" + control.NewID("hook"),
	})
	if err != nil {
		f.t.Fatalf("create rule %q: %v", name, err)
	}
	return rule
}

func (f alertFixture) fire(severity string) { f.fireHook("sql", severity) }

// fireHook ingests one attack event. The store's clock ticks at every
// reading, so deliveries of successive events are created in order, which the
// claim order and "newest first" lists rely on.
func (f alertFixture) fireHook(hook string, severity string) {
	f.t.Helper()
	if _, err := f.store.IngestEvent(AsAgentOf(f.t, f.store, f.app), f.event(hook, severity)); err != nil {
		f.t.Fatalf("ingest event: %v", err)
	}
}

// fireBatch ingests one attack event through the batch endpoint's path.
func (f alertFixture) fireBatch(hook string, severity string) {
	f.t.Helper()
	event := f.event(hook, severity)
	event.ID = control.NewID("client")
	if result, err := f.store.IngestEventsBatch(AsAgentOf(f.t, f.store, f.app), []control.SecurityEvent{event}); err != nil || result.Accepted != 1 {
		f.t.Fatalf("ingest batch: %+v %v", result, err)
	}
}

func (f alertFixture) event(hook string, severity string) control.SecurityEvent {
	return control.SecurityEvent{Type: "attack", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID, Hook: hook, Severity: severity, Message: "probe"}
}

func (f alertFixture) disable(ruleID string) {
	f.t.Helper()
	disabled := false
	if _, err := updateRule(f.actor.In(f.t.Context()), f.store, ruleID, control.AlertRulePatch{Enabled: &disabled}); err != nil {
		f.t.Fatalf("disable rule: %v", err)
	}
}

func (f alertFixture) enable(ruleID string) {
	f.t.Helper()
	enabled := true
	if _, err := updateRule(f.actor.In(f.t.Context()), f.store, ruleID, control.AlertRulePatch{Enabled: &enabled}); err != nil {
		f.t.Fatalf("enable rule: %v", err)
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

// deliveries lists the deliveries the query selects among every application's.
func (f alertFixture) deliveries(query control.AlertDeliveryQuery) []control.AlertDelivery {
	f.t.Helper()
	query.Scope = tenancy.All()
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

// markDelivered sends a delivery the way the worker does: claim, begin the
// send, then complete it.
func markDelivered(t *testing.T, store control.Store, deliveryID string) {
	t.Helper()
	for _, claimed := range mustClaim(t, store) {
		if claimed.ID == deliveryID {
			begin(t, store, "storetest", deliveryID)
			if _, err := store.CompleteAlertDelivery(t.Context(), "storetest", deliveryID, "delivered", "", 0); err != nil {
				t.Fatalf("complete: %v", err)
			}
			return
		}
	}
	t.Fatalf("delivery %s was not claimable", deliveryID)
}

// begin begins a send the worker claimed, with a minute to finish it.
func begin(t *testing.T, store control.Store, worker string, deliveryID string) {
	t.Helper()
	if err := store.BeginAlertDispatch(t.Context(), worker, deliveryID, time.Minute); err != nil {
		t.Fatalf("%s begins sending %s: %v", worker, deliveryID, err)
	}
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
	claimed, err := store.ClaimAlertDeliveries(t.Context(), "storetest", 500, time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	return claimed
}

// updateRule edits the rule as the caller of ctx, prepared against the revision
// the caller reads now.
func updateRule(ctx context.Context, store control.Store, ruleID string, patch control.AlertRulePatch) (control.AlertRule, error) {
	if current, err := store.GetAlertRule(ctx, ruleID); err == nil {
		patch.ExpectedRevision = current.Revision
	}
	return store.UpdateAlertRule(ctx, ruleID, patch)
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
// installation's own rules stay.
func AlertRulesOfDeletedApplicationsAreAbsent(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	appRule := f.rule(f.app.ID, "App rule", "true")
	installationRule := f.rule("", "Org rule", "true")
	f.fire("high")
	if len(f.deliveries(control.AlertDeliveryQuery{RuleID: appRule.ID})) != 1 || len(f.deliveries(control.AlertDeliveryQuery{RuleID: installationRule.ID, ApplicationID: f.app.ID})) != 1 {
		t.Fatalf("expected both rules to fire before the delete")
	}
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	rules, err := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All()})
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if slices.Contains(ruleIDs(rules), appRule.ID) || !slices.Contains(ruleIDs(rules), installationRule.ID) {
		t.Fatalf("expected only the installation rule among %v", ruleIDs(rules))
	}
	if _, err := store.GetAlertRule(ctx, appRule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected the deleted application's rule to be missing, got %v", err)
	}
	if _, err := store.GetAlertRule(ctx, installationRule.ID); err != nil {
		t.Fatalf("installation rule must remain: %v", err)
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
	if claimed := mustClaim(t, store); len(claimed) != 0 {
		t.Fatalf("nothing of a deleted application is sent: %s", brief(claimed))
	}
}

// AlertConditionOfAnEarlierVersionStaysLegacy checks that a condition reads
// as the version that stored it wrote it. A rule an earlier version stored
// reads its condition as legacy text through every read and every patch that
// leaves the condition alone, so text that only looks like today's form never
// fires; a condition patched by this version is this version's.
func AlertConditionOfAnEarlierVersionStaysLegacy(t *testing.T, h AlertHarness) {
	t.Helper()
	ctx := h.Admin.In(t.Context())
	f := newAlertFixture(t, h)
	const looksCurrent = `v2:hook equals "sql"`
	rule := func(name string, condition string) control.AlertRule {
		return control.AlertRule{ApplicationID: f.app.ID, Name: name, Enabled: true, EventType: "attack", Severity: "high", Condition: condition, Target: "https://hooks.example.test/notify"}
	}
	earlier := h.StoreEarlierRule(t, rule("earlier, looks current", looksCurrent))
	h.StoreEarlierRule(t, rule("earlier, legacy", "hook == sql"))
	// A rule this version creates is its own, whatever the caller says.
	current := rule("current", looksCurrent)
	current.LegacyCondition = true
	if _, err := h.Store.CreateAlertRule(h.Admin.In(ctx), current); err != nil {
		t.Fatal(err)
	}
	check := func(when string, wantFired map[string]int, wantLegacy map[string]bool) {
		t.Helper()
		f.fireHook("sql", "high")
		listed, err := h.Store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All(), ApplicationID: f.app.ID})
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range listed {
			got, err := h.Store.GetAlertRule(ctx, rule.ID)
			if err != nil || got.LegacyCondition != rule.LegacyCondition || rule.LegacyCondition != wantLegacy[rule.Name] {
				t.Errorf("%s: %s is listed legacy=%v and read legacy=%v, want %v (%v)", when, rule.Name, rule.LegacyCondition, got.LegacyCondition, wantLegacy[rule.Name], err)
			}
			if fired := len(f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})); fired != wantFired[rule.Name] {
				t.Errorf("%s: %s fired %d times, want %d", when, rule.Name, fired, wantFired[rule.Name])
			}
		}
	}
	check("as stored", map[string]int{"earlier, looks current": 0, "earlier, legacy": 1, "current": 1},
		map[string]bool{"earlier, looks current": true, "earlier, legacy": true, "current": false})

	renamed := "earlier, renamed"
	if _, err := updateRule(h.Admin.In(ctx), h.Store, earlier, control.AlertRulePatch{Name: &renamed}); err != nil {
		t.Fatal(err)
	}
	check("after a rename", map[string]int{renamed: 0, "earlier, legacy": 2, "current": 2},
		map[string]bool{renamed: true, "earlier, legacy": true, "current": false})

	condition := looksCurrent
	if _, err := updateRule(h.Admin.In(ctx), h.Store, earlier, control.AlertRulePatch{Condition: &condition}); err != nil {
		t.Fatal(err)
	}
	check("after this version wrote the condition", map[string]int{renamed: 1, "earlier, legacy": 3, "current": 3},
		map[string]bool{renamed: false, "earlier, legacy": true, "current": false})
}

// AlertRuleDeleteKeepsHistory checks that deleting a rule hides it, stops it
// firing, cancels what was queued and leaves past deliveries listed under the
// rule's name.
func AlertRuleDeleteKeepsHistory(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Doomed", "true")
	f.fire("high")
	f.fire("high")
	sent := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})[0]
	markDelivered(t, store, sent.ID)
	if err := store.DeleteAlertRule(admin.In(ctx), rule.ID); err != nil {
		t.Fatalf("delete rule: %v", err)
	}
	if err := store.DeleteAlertRule(admin.In(ctx), rule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting twice must answer not found, got %v", err)
	}
	if _, err := store.GetAlertRule(ctx, rule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected a deleted rule to be missing, got %v", err)
	}
	if rules, _ := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All()}); slices.Contains(ruleIDs(rules), rule.ID) {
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
func DisablingAnAlertRuleCancelsQueuedDeliveries(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Pausable", "true")
	other := f.rule(f.app.ID, "Unrelated", "true")
	f.fire("high")
	disabled := false
	updated, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Enabled: &disabled})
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
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Enabled: &enabled}); err != nil {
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
func AlertDeliveriesFilterAndPage(t *testing.T, h AlertHarness) {
	t.Helper()
	store := h.Store
	f := newAlertFixture(t, h)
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
	if got, err := f.store.ListAlertDeliveries(t.Context(), control.AlertDeliveryQuery{Scope: tenancy.Only("app_elsewhere")}); err != nil || len(got) != 0 {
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

// AlertRulesOfTheInstallationAreReadOnlyToScopedCallers checks that a caller
// limited to some applications reads installation-wide rules and those of its
// own applications, changes only the latter, and never sees other applications'.
func AlertRulesOfTheInstallationAreReadOnlyToScopedCallers(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	other := newAlertFixture(t, h)
	installationRule := f.rule("", "Everyone", "true")
	ownRule := f.rule(f.app.ID, "Own", "true")
	foreignRule := f.rule(other.app.ID, "Foreign", "true")
	scoped := scopedOperator(t, store, admin, "rules", f.app.ID).In(t.Context())

	rules, err := store.ListAlertRules(scoped, control.AlertRuleQuery{Scope: tenancy.Only(f.app.ID)})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	ids := ruleIDs(rules)
	if !slices.Contains(ids, installationRule.ID) || !slices.Contains(ids, ownRule.ID) || slices.Contains(ids, foreignRule.ID) {
		t.Fatalf("a scoped list holds installation and own rules only, got %v", ids)
	}
	for _, id := range []string{installationRule.ID, ownRule.ID} {
		if _, err := store.GetAlertRule(scoped, id); err != nil {
			t.Fatalf("get %s: %v", id, err)
		}
	}
	if _, err := store.GetAlertRule(scoped, foreignRule.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("another application's rule must be hidden, got %v", err)
	}
	name := "Renamed"
	if _, err := updateRule(scoped, store, installationRule.ID, control.AlertRulePatch{Name: &name}); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("an installation rule is read-only to a scoped caller, got %v", err)
	}
	if err := store.DeleteAlertRule(scoped, installationRule.ID); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("an installation rule cannot be deleted by a scoped caller, got %v", err)
	}
	if _, err := store.CreateAlertRule(scoped, control.AlertRule{Name: "New", EventType: "attack", Severity: "low", Target: "https://hooks.example.test/x"}); !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("a scoped caller cannot create an installation rule, got %v", err)
	}
	if _, err := updateRule(scoped, store, ownRule.ID, control.AlertRulePatch{Name: &name}); err != nil {
		t.Fatalf("own rule is editable: %v", err)
	}
	if _, err := store.GetAlertRule(ctx, installationRule.ID); err != nil {
		t.Fatalf("an unscoped caller still changes it: %v", err)
	}
	if _, err := updateRule(admin.In(ctx), store, installationRule.ID, control.AlertRulePatch{Name: &name}); err != nil {
		t.Fatalf("an unscoped caller changes installation rules: %v", err)
	}
}

// AlertRulesStoreWhatTheContractAllows checks every event type and severity
// the contract names, the patch semantics and the last-delivery summary.
func AlertRulesStoreWhatTheContractAllows(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	for _, eventType := range []string{"attack", "hook", "performance", "crash", "error", "dependency"} {
		for _, severity := range []string{"critical", "high", "medium", "low"} {
			rule, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{
				ApplicationID: f.app.ID, Name: eventType + "/" + severity, EventType: eventType, Severity: severity, Target: "https://hooks.example.test/a",
			})
			if err != nil || rule.EventType != eventType || rule.Severity != severity || rule.Condition != "true" {
				t.Fatalf("%s/%s: %#v %v", eventType, severity, rule, err)
			}
		}
	}
	rule := f.rule(f.app.ID, "Patched", "hook == sql && severity at_least high")
	description, severity := "pages the on-call", "low"
	updated, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Description: &description, Severity: &severity})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	if updated.Name != "Patched" || updated.Description != description || updated.Severity != "low" || updated.Condition != rule.Condition || updated.Target != rule.Target || !updated.Enabled {
		t.Fatalf("members the patch leaves out must stay: %#v", updated)
	}
	if updated.UpdatedAt.Before(rule.UpdatedAt) {
		t.Fatalf("updated_at must not go back: %#v", updated)
	}
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("an empty patch is invalid, got %v", err)
	}
	info := "info"
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Severity: &info}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("info is not a notification label, got %v", err)
	}
	if _, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{ApplicationID: f.app.ID, Name: "info", EventType: "attack", Severity: "info", Target: "https://hooks.example.test/a"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a created rule's severity is a notification label too, got %v", err)
	}
	badTarget := "ftp://hooks.example.test"
	if _, err := updateRule(admin.In(ctx), store, rule.ID, control.AlertRulePatch{Target: &badTarget}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a patched target is validated, got %v", err)
	}
	if _, err := updateRule(admin.In(ctx), store, "alr_missing", control.AlertRulePatch{Name: &description}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("a missing rule is not found, got %v", err)
	}
	if _, err := store.CreateAlertRule(admin.In(ctx), control.AlertRule{ApplicationID: "app_missing", Name: "x", EventType: "attack", Severity: "low", Target: "https://hooks.example.test/x"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a rule of a missing application is invalid input, got %v", err)
	}
	if got, err := store.GetAlertRule(ctx, rule.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("a rule that never fired has no last delivery: %#v %v", got, err)
	}
	f.fire("critical")
	listed, err := store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: tenancy.All(), ApplicationID: f.app.ID})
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

// AlertRuleChangedBeforeIngestQueuesNothing checks that an event ingested after
// a rule was disabled or deleted queues nothing for it, through both ingest
// paths, and that an event ingested before is cancelled with the rule.
func AlertRuleChangedBeforeIngestQueuesNothing(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	disabled := f.rule(f.app.ID, "Disabled first", "true")
	deleted := f.rule(f.app.ID, "Deleted first", "true")
	live := f.rule(f.app.ID, "Cancelled later", "true")
	f.disable(disabled.ID)
	if err := store.DeleteAlertRule(admin.In(ctx), deleted.ID); err != nil {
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

// AlertLastDeliveryShowsOnlyWhatTheCallerMaySee checks that an installation-wide
// rule's last delivery is the newest one the caller may see: within its scope,
// within the application filter and within live applications.
func AlertLastDeliveryShowsOnlyWhatTheCallerMaySee(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	a := newAlertFixture(t, h)
	b := newAlertFixture(t, h)
	c := newAlertFixture(t, h)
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
		t.Fatalf("the installation rule is missing from the list")
		return nil
	}
	if got := last(ctx, ""); got == nil || got.Status != "queued" {
		t.Fatalf("an unrestricted caller sees the newest delivery, of application b: %v", got)
	}
	if got := last(tenancy.WithScope(ctx, tenancy.Only(a.app.ID)), ""); got == nil || got.Status != "delivered" || !got.At.Equal(aDelivery.CreatedAt) {
		t.Fatalf("a caller limited to application a must not see application b's delivery: %v", got)
	}
	if got := last(tenancy.WithScope(ctx, tenancy.Only(c.app.ID)), ""); got != nil {
		t.Fatalf("a caller limited to an application the rule never fired for sees no delivery: %v", got)
	}
	if got := last(ctx, a.app.ID); got == nil || got.Status != "delivered" {
		t.Fatalf("the application filter narrows the last delivery too: %v", got)
	}
	if err := store.DeleteApplication(admin.In(ctx), b.app.ID); err != nil {
		t.Fatal(err)
	}
	if got := last(ctx, ""); got == nil || got.Status != "delivered" {
		t.Fatalf("a deleted application's delivery is no longer the last: %v", got)
	}
}

// AlertSendClaimedBeforeItsApplicationWasDeletedIsRefused checks deliveries a
// worker claimed before their application was deleted, of an installation
// rule and of the application's own: neither may begin its send.
func AlertSendClaimedBeforeItsApplicationWasDeletedIsRefused(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rules := []control.AlertRule{f.rule("", "Everywhere", "true"), f.rule(f.app.ID, "Own", "true")}
	f.fire("high")
	ids := []string{f.delivery(rules[0].ID).ID, f.delivery(rules[1].ID).ID}
	if claimed := claimAs(t, store, "worker-a", time.Minute); len(claimed) != 2 {
		t.Fatalf("the worker claims both deliveries: %s", brief(slices.Collect(maps.Values(claimed))))
	}
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		if err := store.BeginAlertDispatch(ctx, "worker-a", id, time.Minute); !errors.Is(err, control.ErrLeaseLost) {
			t.Fatalf("the %s rule's delivery of a deleted application must not be sent, got %v", rules[i].Name, err)
		}
	}
}

// AlertCleanupOfOneApplicationKeepsAnothersDeliveries checks maintenance
// cleanup limited to one application: cleaning its deliveries leaves another
// application's alone, and cleaning only its events takes the deliveries of
// those events with them, as removing an event always does.
func AlertCleanupOfOneApplicationKeepsAnothersDeliveries(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	a, b := newAlertFixture(t, h), newAlertFixture(t, h)
	a.rule("", "Everywhere", "true")
	a.fire("high")
	b.fire("high")
	cleanup := func(request control.MaintenanceCleanupRequest) map[string]int {
		t.Helper()
		request.ApplicationID, request.Before, request.Confirmation = a.app.ID, time.Now().Add(time.Hour), "CLEAR_OPERATIONAL_DATA"
		report, err := store.MaintenanceCleanup(admin.In(t.Context()), request)
		if err != nil {
			t.Fatalf("cleanup: %v", err)
		}
		return report.Counts
	}
	stored := func() [2]int { return [2]int{h.StoredDeliveries(t, a.app.ID), h.StoredDeliveries(t, b.app.ID)} }

	if counts := cleanup(control.MaintenanceCleanupRequest{IncludeAlertDeliveries: true}); counts["alert_deliveries"] != 1 || stored() != [2]int{0, 1} {
		t.Fatalf("cleaning application a's deliveries removes its one and keeps b's: counted %d, stored a and b %v", counts["alert_deliveries"], stored())
	}
	a.fire("high")
	if counts := cleanup(control.MaintenanceCleanupRequest{IncludeEvents: true}); counts["events"] != 2 || stored() != [2]int{0, 1} {
		t.Fatalf("cleaning application a's events removes both and the delivery of the second, and keeps b's: counted %d, stored a and b %v", counts["events"], stored())
	}
}

// AlertSendInFlightWhenItsApplicationIsDeletedFinishes checks the sends a
// worker had begun when their application was deleted, of an installation
// rule and of the application's own: each finishes and records how it ended,
// as BeginAlertDispatch promises. A send that was delivered stays delivered;
// one that asks for a retry ends cancelled, since nothing of a deleted
// application is sent again. Neither shows in a read afterwards.
func AlertSendInFlightWhenItsApplicationIsDeletedFinishes(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	everywhere, own := f.rule("", "Everywhere", "true"), f.rule(f.app.ID, "Own", "true")
	f.fire("high")
	delivered, retried := f.delivery(everywhere.ID).ID, f.delivery(own.ID).ID
	claimAs(t, store, "worker-a", time.Minute)
	begin(t, store, "worker-a", delivered)
	begin(t, store, "worker-a", retried)
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := store.CompleteAlertDelivery(ctx, "worker-a", delivered, "delivered", "", 0); err != nil || got.Status != "delivered" || got.Attempts != 1 {
		t.Fatalf("a send that was delivered records it: %#v %v", got, err)
	}
	if got, err := store.CompleteAlertDelivery(ctx, "worker-a", retried, "queued", "the target did not answer", time.Second); err != nil || got.Status != "cancelled" || got.Attempts != 1 || got.NextAttemptAt != nil {
		t.Fatalf("a send that asks for a retry ends cancelled: %#v %v", got, err)
	}
	h.Elapse(t, time.Hour)
	if claimed := claimAs(t, store, "worker-b", time.Minute); len(claimed) != 0 {
		t.Fatalf("nothing of a deleted application is sent again: %s", brief(slices.Collect(maps.Values(claimed))))
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: everywhere.ID}); len(got) != 0 {
		t.Fatalf("deliveries of a deleted application are not listed: %s", brief(got))
	}
}

// AlertDeliveriesGoWithTheirPurgedEvent checks a purge from the recycle bin:
// the purged event's deliveries go with it, as they do with an event cleanup
// purges, and another event's stay.
func AlertDeliveriesGoWithTheirPurgedEvent(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule(f.app.ID, "Every attack", "true")
	f.fire("high")
	f.fire("high")
	fired := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID})
	if len(fired) != 2 {
		t.Fatalf("each event fires the rule once: %s", brief(fired))
	}
	purged, kept := fired[0].EventID, fired[1].EventID
	for _, step := range []struct {
		name   string
		change func(context.Context, []string) ([]string, error)
	}{{"delete", store.DeleteEvents}, {"purge", store.PurgeEvents}} {
		if ids, err := step.change(admin.In(ctx), []string{purged}); err != nil || len(ids) != 1 {
			t.Fatalf("%s the event: %v %v", step.name, ids, err)
		}
	}
	if stored := h.StoredDeliveries(t, f.app.ID); stored != 1 {
		t.Fatalf("the purged event's delivery is gone and the other stays, got %d stored", stored)
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].EventID != kept {
		t.Fatalf("only the other event's delivery is listed: %s", brief(got))
	}
}

// AlertIngestAfterItsApplicationWasDeletedQueuesNothing checks an ingest that
// was authorized before its application was deleted and runs after: through
// either ingest path it is refused as unauthorized and stores no delivery, and
// the installation rule's last delivery stays the one before.
func AlertIngestAfterItsApplicationWasDeletedQueuesNothing(t *testing.T, h AlertHarness) {
	t.Helper()
	store, admin := h.Store, h.Admin
	ctx := admin.In(t.Context())
	f := newAlertFixture(t, h)
	rule := f.rule("", "Everywhere", "true")
	f.fire("high")
	before := f.delivery(rule.ID)
	markDelivered(t, store, before.ID)
	authorized := AsAgentOf(t, store, f.app)
	if err := store.DeleteApplication(admin.In(ctx), f.app.ID); err != nil {
		t.Fatal(err)
	}
	stored := h.StoredDeliveries(t, f.app.ID)
	if _, err := store.IngestEvent(authorized, f.event("sql", "high")); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a single ingest after the delete is refused, got %v", err)
	}
	late := f.event("sql", "high")
	late.ID = control.NewID("client")
	if _, err := store.IngestEventsBatch(authorized, []control.SecurityEvent{late}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a batch ingest after the delete is refused, got %v", err)
	}
	if late := h.StoredDeliveries(t, f.app.ID) - stored; late != 0 {
		t.Fatalf("the late ingests store no delivery, got %d", late)
	}
	if got := f.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 0 {
		t.Fatalf("deliveries of a deleted application are not listed: %s", brief(got))
	}
	if got, err := store.GetAlertRule(ctx, rule.ID); err != nil || got.LastDelivery != nil {
		t.Fatalf("the rule's last delivery is not one of a deleted application: %v %v", got.LastDelivery, err)
	}
	if claimed := mustClaim(t, store); len(claimed) != 0 {
		t.Fatalf("nothing of a deleted application is sent: %s", brief(claimed))
	}
}
