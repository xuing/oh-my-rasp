package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestPostgresStoreRejectsDuplicateNames(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.UniqueNames(t, store, adminID)
}

func TestPostgresStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AgentRegistrationNeedsEnvironment(t, store, adminID)
}

func TestPostgresStoreResourceOwnersByPrimaryKey(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ResourceOwnersByPrimaryKey(t, store, adminID)
}

func TestPostgresStoreComparesAPasswordForMalformedSignInEmails(t *testing.T) {
	store, admin := openSeededActor(t)
	checks := &storetest.PasswordChecks{}
	storetest.MalformedSignInEmails(t, store.WithPasswordCheck(checks.Check), checks, admin)
}

func TestPostgresStoreNamesAnAccountByItsKey(t *testing.T) {
	store, admin := openSeededActor(t)
	checks := &storetest.PasswordChecks{}
	storetest.AccountIdentity(t, store.WithPasswordCheck(checks.Check), checks, admin)
}

func TestPostgresStoreRefusesAccountEmailsWithControlCharacters(t *testing.T) {
	store, admin := openSeededActor(t)
	storetest.AccountEmailsHoldNoControlCharacters(t, store, admin)
}

func TestPostgresStoreReadsApplications(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ApplicationReads(t, store, adminID)
}

func TestPostgresStoreUpdatesApplicationsAndEnvironments(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ApplicationUpdates(t, store, adminID)
}

func TestPostgresStoreRotatesSecretsByVersion(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.SecretRotation(t, store, adminID)
}

func TestPostgresStoreHidesDeletedApplicationDependents(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DeletedApplicationIsGone(t, store, adminID)
}

func TestPostgresStoreSerializesRegistrationWithEnvironmentDeletion(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.RegistrationRacesEnvironmentDeletion(t, store, adminID)
}

func TestPostgresStoreDefaultsAgentRuntime(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AgentRegistrationDefaults(t, store, adminID)
}

func TestPostgresStoreCreatesApplicationsAtomically(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ApplicationCreationIsAtomic(t, store, adminID)
}

func TestPostgresStoreKeepsADeletedApplicationsInventoryUntilCleanup(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.DeletedApplicationKeepsInventory(t, store, admin.UserID)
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

func TestPostgresStoreDependencyLegacyRowAdoption(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DependencyLegacyRowAdoption(t, store, adminID)
}

func TestPostgresStoreObservationTimesAreMicroseconds(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ObservationTimesAreMicroseconds(t, store, adminID)
}

func TestPostgresStoreStaleReportsAreNotAudited(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.StaleReportsAreNotAudited(t, store, adminID)
}

func TestPostgresStoreReportsAfterAgentDeletion(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ReportsAfterAgentDeletion(t, store, adminID)
}

func TestPostgresStoreBaselineReingestDropsDerivedAgentNames(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.BaselineReingestDropsDerivedAgentNames(t, store, adminID)
}

func TestPostgresStoreInventoryInputsAndStaleAnswersAreCopies(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.InventoryInputsAndStaleAnswersAreCopies(t, store, adminID)
}

func TestPostgresStoreBrowsesEventsNewestFirst(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsBrowseNewestFirst(t, store, adminID)
}

func TestPostgresStoreEventFiltersSelectByOwnerAndDimension(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventFiltersSelectByOwnerAndDimension(t, store, adminID)
}

func TestPostgresStoreEventFacetsCountWhatTheListSelects(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventFacetsCountWhatTheListSelects(t, store, adminID)
}

func TestPostgresStoreEventRecycleBin(t *testing.T) {
	store, _ := openIsolatedStore(t, time.Now)
	storetest.EventRecycleBin(t, store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword))
}

func TestPostgresStorePurgedEventsStayPurgedOnReplay(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.PurgedEventsStayPurgedOnReplay(t, store, adminID)
}

func TestPostgresStoreCleanupWithoutAnalyticsKeepsWhatItPurges(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.CleanupWithoutAnalyticsKeepsWhatItPurges(t, store, adminID)
}

func TestPostgresStoreEventBatchesAreJudgedAgainstTheActorAsTheyAre(t *testing.T) {
	store, _ := openIsolatedStore(t, time.Now)
	storetest.EventBatchesAreJudgedAgainstTheActorAsTheyAre(t, store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword))
}

func TestPostgresStoreEventsKeepTheTimesStoresCanHold(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsKeepTheTimesStoresCanHold(t, store, adminID)
}

func TestPostgresStoreEventDeletersAreRecordedAsTheyWere(t *testing.T) {
	store, _ := openIsolatedStore(t, time.Now)
	storetest.EventDeletersAreRecordedAsTheyWere(t, store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword))
}

func TestPostgresStoreEventsOfADeletedApplicationShowNoAgent(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsOfADeletedApplicationShowNoAgent(t, store, adminID)
}

func TestPostgresStoreEventTimeBoundsMeanTheSameInBothStores(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventTimeBoundsMeanTheSameInBothStores(t, store, adminID)
}

func TestPostgresStoreEventHookFacetsKeepTheBusiestHooks(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventHookFacetsKeepTheBusiestHooks(t, store, adminID)
}

func TestPostgresStoreEventsAreCopiedInAndOut(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsAreCopiedInAndOut(t, store, adminID)
}

func TestPostgresStoreEventsKeepTheSeverityTheAgentReported(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsKeepTheSeverityTheAgentReported(t, store, adminID)
}
