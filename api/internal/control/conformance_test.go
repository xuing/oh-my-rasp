package control_test

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestMemoryStoreRejectsDuplicateNames(t *testing.T) {
	storetest.UniqueNames(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreListsApplicationsWithoutSecrets(t *testing.T) {
	storetest.ApplicationListOmitsSecrets(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	storetest.AgentRegistrationNeedsEnvironment(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreResourceOwnersByPrimaryKey(t *testing.T) {
	storetest.ResourceOwnersByPrimaryKey(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range storetest.AlertScenarios {
		t.Run(name, func(t *testing.T) {
			clock := storetest.NewClock()
			store := control.NewMemoryStore(clock.Now)
			check(t, storetest.AlertHarness{
				Store:  store,
				Actor:  "usr_admin",
				Elapse: func(_ *testing.T, d time.Duration) { clock.Advance(d) },
				StoredDeliveries: func(_ *testing.T, applicationID string) int {
					return store.StoredAlertDeliveries(applicationID)
				},
				StoreEarlierRule: func(_ *testing.T, rule control.AlertRule) string {
					return store.StoreEarlierAlertRule(rule).ID
				},
			})
		})
	}
}
