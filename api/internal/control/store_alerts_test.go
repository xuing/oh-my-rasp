package control

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Beginning a send checks that the delivery may still be sent rather than
// trusting that whatever made it unsendable also cancelled it. No operation
// of the memory store leaves such a delivery queued under a live claim today,
// as disabling or deleting a rule cancels its claims and deleting an
// application drops its deliveries, so each case here makes the change
// directly: the refusal must not depend on those other writers.
func TestMemoryDispatchRefusesAnUnsendableClaimLeftQueued(t *testing.T) {
	for name, unsendable := range map[string]func(s *MemoryStore, rule AlertRule){
		"the rule's activation ended": func(s *MemoryStore, rule AlertRule) {
			rule.Activation++
			s.alertRules[rule.ID] = rule
		},
		"the rule's application is gone": func(s *MemoryStore, rule AlertRule) {
			rule.ApplicationID = "app_gone"
			s.alertRules[rule.ID] = rule
		},
		"the delivery's application is gone": func(s *MemoryStore, rule AlertRule) {
			delete(s.applications, "app_default")
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			store := must(NewMemoryStoreWithSeed(time.Now, MemorySeed{ApplicationID: "app_default"}))
			rule, err := store.CreateAlertRule(ctx, "usr_admin", AlertRule{
				Name: "Everywhere", Enabled: true, EventType: "attack", Severity: "high", Target: "https://hooks.example.test/x",
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.IngestEvent(ctx, SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env", AgentID: "agt", Severity: "high", Message: "m"}); err != nil {
				t.Fatal(err)
			}
			claimed, err := store.ClaimAlertDeliveries(ctx, "worker-a", 10, time.Minute)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claim: %+v %v", claimed, err)
			}
			store.mu.Lock()
			unsendable(store, store.alertRules[rule.ID])
			store.mu.Unlock()
			if err := store.BeginAlertDispatch(ctx, "worker-a", claimed[0].ID, time.Minute); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("the send must be refused, got %v", err)
			}
			if got := store.alertDeliveries[claimed[0].ID]; got.Status != "cancelled" || got.ClaimedBy != "" {
				t.Fatalf("the refused delivery is cancelled: %#v", got)
			}
		})
	}
}
