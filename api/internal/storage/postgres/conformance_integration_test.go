package postgres

import (
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestPostgresStoreRejectsDuplicateNames(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.UniqueNames(t, store, adminID)
}

func TestPostgresStoreListsApplicationsWithoutSecrets(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ApplicationListOmitsSecrets(t, store, adminID)
}

func TestPostgresStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AgentRegistrationNeedsEnvironment(t, store, adminID)
}

func TestPostgresStoreResourceOwnersByPrimaryKey(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ResourceOwnersByPrimaryKey(t, store, adminID)
}

func TestPostgresStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range map[string]func(*testing.T, control.Store, string){
		"rules of a deleted application are absent":           storetest.AlertRulesOfDeletedApplicationsAreAbsent,
		"deleting a rule keeps its history":                   storetest.AlertRuleDeleteKeepsHistory,
		"disabling a rule cancels queued deliveries":          storetest.DisablingAnAlertRuleCancelsQueuedDeliveries,
		"deliveries filter and page":                          storetest.AlertDeliveriesFilterAndPage,
		"organization rules are read-only to scoped callers":  storetest.AlertRulesOfTheOrganizationAreReadOnlyToScopedCallers,
		"the contract's event types and severities are saved": storetest.AlertRulesStoreWhatTheContractAllows,
	} {
		t.Run(name, func(t *testing.T) {
			store, adminID := openSeededStore(t)
			forgetAlertFootprint(t, store)
			check(t, store, adminID)
		})
	}
}
