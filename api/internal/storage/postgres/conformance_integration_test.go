package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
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

func TestPostgresStoreOverviewCounts(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.OverviewCounts(t, store, adminID)
}

// withOutboxCleanup removes the events of the application a scenario ingested
// when the test ends: hundreds of events would leave the shared outbox undrained
// for the tests that count on it.
func withOutboxCleanup(t *testing.T, store *Store, scenario func() (applicationID string)) {
	t.Helper()
	var applicationID string
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM alert_deliveries WHERE application_id = $1`,
			`DELETE FROM event_retractions WHERE application_id = $1`,
			`DELETE FROM event_ingest_outbox WHERE application_id = $1`,
		} {
			if _, err := store.db.ExecContext(context.Background(), statement, applicationID); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
	applicationID = scenario()
}

func TestPostgresStoreOverviewCountsEventsUntilTheyArePurged(t *testing.T) {
	store, adminID := openSeededStore(t)
	withOutboxCleanup(t, store, func() string { return storetest.OverviewCountsEventsUntilTheyArePurged(t, store, adminID) })
}

func TestPostgresStoreOverviewFoldsSpellings(t *testing.T) {
	store, adminID := openSeededStore(t)
	withOutboxCleanup(t, store, func() string { return storetest.OverviewFoldsSpellings(t, store, adminID) })
}

func TestPostgresStoreOverviewFoldsActionPadding(t *testing.T) {
	store, adminID := openSeededStore(t)
	withOutboxCleanup(t, store, func() string { return storetest.OverviewFoldsActionPadding(t, store, adminID) })
}

func TestPostgresStoreOverviewFoldsAlgorithmAliases(t *testing.T) {
	store, adminID := openSeededStore(t)
	withOutboxCleanup(t, store, func() string { return storetest.OverviewFoldsAlgorithmAliases(t, store, adminID) })
}

func TestPostgresStoreRuleOverheadNamesOnlyVisiblePolicies(t *testing.T) {
	store, adminID := openSeededStore(t)
	stub := &observabilityStub{report: control.NewObservabilityReport()}
	store.WithEventAnalytics(stub)
	t.Cleanup(func() { store.WithEventAnalytics(nil) })
	storetest.RuleOverheadPolicyNames(t, store, adminID, func(_ string, policyIDs []string) {
		items := make([]control.RuleOverhead, len(policyIDs))
		for i, id := range policyIDs {
			items[i] = control.RuleOverhead{Algorithm: "rule", Hook: "sql", PolicyID: id, PolicyVersion: 1}
		}
		stub.report.RuleOverhead = control.Dataset[control.RuleOverhead]{Available: true, Items: items}
	})
}
