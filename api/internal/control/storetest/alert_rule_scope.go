package storetest

import (
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// AlertRulesFireOnlyForTheirApplication checks that a rule of one application
// queues a delivery for that application's event and none for the same event
// of another application.
func AlertRulesFireOnlyForTheirApplication(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	h := AlertHarness{Store: store, Actor: actorID}
	a, b := newAlertFixture(t, h), newAlertFixture(t, h)
	rule := a.rule(a.app.ID, "Application a only", "true")
	a.fire("high")
	b.fire("high")
	if got := a.deliveries(control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 1 || got[0].ApplicationID != a.app.ID {
		t.Fatalf("the rule fires once, for its own application's event: %s", brief(got))
	}
	if got := b.deliveries(control.AlertDeliveryQuery{ApplicationID: b.app.ID}); len(got) != 0 {
		t.Fatalf("another application's event queues nothing for the rule: %s", brief(got))
	}
}
