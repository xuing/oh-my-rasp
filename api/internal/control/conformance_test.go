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
	for name, check := range alertConformance {
		t.Run(name, func(t *testing.T) { check(t, control.NewMemoryStore(time.Now), "usr_admin") })
	}
}

var alertConformance = map[string]func(*testing.T, control.Store, string){
	"rules of a deleted application are absent":           storetest.AlertRulesOfDeletedApplicationsAreAbsent,
	"deleting a rule keeps its history":                   storetest.AlertRuleDeleteKeepsHistory,
	"disabling a rule cancels queued deliveries":          storetest.DisablingAnAlertRuleCancelsQueuedDeliveries,
	"deliveries filter and page":                          storetest.AlertDeliveriesFilterAndPage,
	"organization rules are read-only to scoped callers":  storetest.AlertRulesOfTheOrganizationAreReadOnlyToScopedCallers,
	"the contract's event types and severities are saved": storetest.AlertRulesStoreWhatTheContractAllows,
}
