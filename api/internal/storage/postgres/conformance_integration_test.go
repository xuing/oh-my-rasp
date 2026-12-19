package postgres

import (
	"testing"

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

func TestPostgresStoreDependencyInventory(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DependencyInventory(t, store, adminID)
}

func TestPostgresStoreBaselineFindings(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.BaselineFindings(t, store, adminID)
}

func TestPostgresStoreDependencyObservationOrder(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DependencyObservationOrder(t, store, adminID)
}

func TestPostgresStoreBaselineObservationOrder(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.BaselineObservationOrder(t, store, adminID)
}

func TestPostgresStoreBaselineAgentNamesStayWithinTheirScope(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.BaselineAgentNamesStayWithinTheirScope(t, store, adminID)
}

func TestPostgresStoreInventoryAfterAgentDeletion(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.InventoryAfterAgentDeletion(t, store, adminID)
}

func TestPostgresStoreInventoryResultsAreIndependentCopies(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.InventoryResultsAreIndependentCopies(t, store, adminID)
}

func TestPostgresStoreDependencyKeepsEveryReportedVulnerability(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DependencyKeepsEveryReportedVulnerability(t, store, adminID)
}

func TestPostgresStoreDependencyRiskAggregates(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DependencyRiskAggregates(t, store, adminID)
}

func TestPostgresStoreBaselineSearchMatchesEachField(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.BaselineSearchMatchesEachField(t, store, adminID)
}
