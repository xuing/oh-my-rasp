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

func TestMemoryStoreDependencyInventory(t *testing.T) {
	storetest.DependencyInventory(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreBaselineFindings(t *testing.T) {
	storetest.BaselineFindings(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreDependencyObservationOrder(t *testing.T) {
	storetest.DependencyObservationOrder(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreBaselineObservationOrder(t *testing.T) {
	storetest.BaselineObservationOrder(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreBaselineAgentNamesStayWithinTheirScope(t *testing.T) {
	storetest.BaselineAgentNamesStayWithinTheirScope(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreInventoryAfterAgentDeletion(t *testing.T) {
	storetest.InventoryAfterAgentDeletion(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreInventoryResultsAreIndependentCopies(t *testing.T) {
	storetest.InventoryResultsAreIndependentCopies(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreDependencyKeepsEveryReportedVulnerability(t *testing.T) {
	storetest.DependencyKeepsEveryReportedVulnerability(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreDependencyRiskAggregates(t *testing.T) {
	storetest.DependencyRiskAggregates(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreBaselineSearchMatchesEachField(t *testing.T) {
	storetest.BaselineSearchMatchesEachField(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreDependencyLegacyRowAdoption(t *testing.T) {
	storetest.DependencyLegacyRowAdoption(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreObservationTimesAreMicroseconds(t *testing.T) {
	storetest.ObservationTimesAreMicroseconds(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreStaleReportsAreNotAudited(t *testing.T) {
	storetest.StaleReportsAreNotAudited(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreReportsAfterAgentDeletion(t *testing.T) {
	storetest.ReportsAfterAgentDeletion(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreBaselineReingestDropsDerivedAgentNames(t *testing.T) {
	storetest.BaselineReingestDropsDerivedAgentNames(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreInventoryInputsAndStaleAnswersAreCopies(t *testing.T) {
	storetest.InventoryInputsAndStaleAnswersAreCopies(t, control.NewMemoryStore(time.Now), "usr_admin")
}
