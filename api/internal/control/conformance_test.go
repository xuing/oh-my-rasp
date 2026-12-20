package control_test

import (
	"context"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestMemoryStoreRejectsDuplicateNames(t *testing.T) {
	storetest.UniqueNames(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	storetest.AgentRegistrationNeedsEnvironment(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreResourceOwnersByPrimaryKey(t *testing.T) {
	storetest.ResourceOwnersByPrimaryKey(t, control.NewMemoryStore(time.Now), "usr_admin")
}

// seeded is a memory store holding the administrator admin@example.test
// with password.
func seeded(t *testing.T, now func() time.Time, password string) *control.MemoryStore {
	t.Helper()
	store, err := control.NewMemoryStoreWithSeed(now, control.MemorySeed{AdminEmail: "admin@example.test", AdminPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// memoryAdmin is a memory store whose seeded administrator is signed in.
func memoryAdmin(t *testing.T) (*control.MemoryStore, control.Actor) {
	t.Helper()
	store := seeded(t, time.Now, "admin-password")
	return store, storetest.SignIn(t, store, "admin@example.test", "admin-password")
}

func TestMemoryStoreUsers(t *testing.T) {
	for name, check := range map[string]func(*testing.T, control.Store, control.Actor){
		"emails are unique":                       storetest.UserEmailsAreUnique,
		"input is validated":                      storetest.UserInputIsValidated,
		"privilege changes need an admin":         storetest.UserPrivilegeChangesNeedAnAdministrator,
		"callers protect their own account":       storetest.UserCallersProtectTheirOwnAccount,
		"administrators cannot remove each other": storetest.AdministratorsCannotRemoveEachOther,
		"deletion keeps the identity":             storetest.UserDeletionKeepsTheirIdentityInAudit,
		"passwords change and revoke":             storetest.UserPasswordsChangeAndRevokeSessions,
		"disabling ends sessions":                 storetest.UserDisablingEndsSessions,
		"access is its own mode": func(t *testing.T, s control.Store, a control.Actor) {
			storetest.UserAccessIsItsOwnMode(t, s, a, "app_default")
		},
		"administrators are checked": func(t *testing.T, s control.Store, a control.Actor) {
			storetest.UserAdministratorsAreChecked(t, s, a, "app_default")
		},
		"passwords are compared whole": storetest.UserPasswordsAreComparedWhole,
		"deletion keeps authored records": func(t *testing.T, s control.Store, a control.Actor) {
			storetest.UserDeletionKeepsAuthoredRecords(t, s, a, "app_default")
		},
		"search matches name or email":    storetest.UserSearchMatchesNameOrEmail,
		"results cannot change the store": storetest.UserResultsCannotChangeTheStore,
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := memoryAdmin(t)
			check(t, store, admin)
		})
	}
}

func TestMemoryStoreLegacyShortCurrentPasswordStillWorks(t *testing.T) {
	store := seeded(t, time.Now, "short")
	storetest.UserLegacyShortCurrentPasswordStillWorks(t, store, storetest.SignIn(t, store, "admin@example.test", "short"), "short")
}

func TestMemoryStoreRecordsTheLastSignIn(t *testing.T) {
	clock := storetest.NewClock(time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC))
	store := seeded(t, clock.Now, "admin-password")
	storetest.UserRecordsTheLastSignIn(t, store, storetest.SignIn(t, store, "admin@example.test", "admin-password"), clock)
}

func TestMemoryStoreSessionsExpireAtTheirExpiryTime(t *testing.T) {
	clock := storetest.NewClock(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC))
	store := seeded(t, clock.Now, "admin-password")
	storetest.SessionsExpireAtTheirExpiryTime(t, store, storetest.SignIn(t, store, "admin@example.test", "admin-password"), clock)
}

func TestMemoryStoreComparesAPasswordForMalformedSignInEmails(t *testing.T) {
	checks := &storetest.PasswordChecks{}
	store, admin := memoryAdmin(t)
	storetest.MalformedSignInEmails(t, store.WithPasswordCheck(checks.Check), checks, admin)
}

func TestMemoryStoreNamesAnAccountByItsKey(t *testing.T) {
	checks := &storetest.PasswordChecks{}
	store, admin := memoryAdmin(t)
	storetest.AccountIdentity(t, store.WithPasswordCheck(checks.Check), checks, admin)
}

func TestMemoryStoreRefusesAccountEmailsWithControlCharacters(t *testing.T) {
	store, admin := memoryAdmin(t)
	storetest.AccountEmailsHoldNoControlCharacters(t, store, admin)
}

func TestMemoryStoreReadsApplications(t *testing.T) {
	storetest.ApplicationReads(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreUpdatesApplicationsAndEnvironments(t *testing.T) {
	storetest.ApplicationUpdates(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreRotatesSecretsByVersion(t *testing.T) {
	storetest.SecretRotation(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreHidesDeletedApplicationDependents(t *testing.T) {
	storetest.DeletedApplicationIsGone(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreSerializesRegistrationWithEnvironmentDeletion(t *testing.T) {
	storetest.RegistrationRacesEnvironmentDeletion(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreCreatesApplicationsAtomically(t *testing.T) {
	storetest.ApplicationCreationIsAtomic(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreKeepsADeletedApplicationsInventoryUntilCleanup(t *testing.T) {
	storetest.DeletedApplicationKeepsInventory(t, control.NewMemoryStore(time.Now), "usr_admin")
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

func TestMemoryStoreBrowsesEventsNewestFirst(t *testing.T) {
	storetest.EventsBrowseNewestFirst(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventFiltersSelectByOwnerAndDimension(t *testing.T) {
	storetest.EventFiltersSelectByOwnerAndDimension(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventFacetsCountWhatTheListSelects(t *testing.T) {
	storetest.EventFacetsCountWhatTheListSelects(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventRecycleBin(t *testing.T) {
	store, admin := memoryAdmin(t)
	storetest.EventRecycleBin(t, store, admin)
}

func TestMemoryStorePurgedEventsStayPurgedOnReplay(t *testing.T) {
	storetest.PurgedEventsStayPurgedOnReplay(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreCleanupWithoutAnalyticsKeepsWhatItPurges(t *testing.T) {
	storetest.CleanupWithoutAnalyticsKeepsWhatItPurges(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsKeepTheTimesStoresCanHold(t *testing.T) {
	storetest.EventsKeepTheTimesStoresCanHold(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventDeletersAreRecordedAsTheyWere(t *testing.T) {
	store, admin := memoryAdmin(t)
	storetest.EventDeletersAreRecordedAsTheyWere(t, store, admin)
}

func TestMemoryStoreEventBatchesAreJudgedAgainstTheActorAsTheyAre(t *testing.T) {
	store, admin := memoryAdmin(t)
	storetest.EventBatchesAreJudgedAgainstTheActorAsTheyAre(t, store, admin)
}

func TestMemoryStoreEventsOfADeletedApplicationShowNoAgent(t *testing.T) {
	storetest.EventsOfADeletedApplicationShowNoAgent(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventTimeBoundsMeanTheSameInBothStores(t *testing.T) {
	storetest.EventTimeBoundsMeanTheSameInBothStores(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventHookFacetsKeepTheBusiestHooks(t *testing.T) {
	storetest.EventHookFacetsKeepTheBusiestHooks(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsAreCopiedInAndOut(t *testing.T) {
	storetest.EventsAreCopiedInAndOut(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsKeepTheSeverityTheAgentReported(t *testing.T) {
	storetest.EventsKeepTheSeverityTheAgentReported(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewCounts(t *testing.T) {
	storetest.OverviewCounts(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewCountsEventsUntilTheyArePurged(t *testing.T) {
	storetest.OverviewCountsEventsUntilTheyArePurged(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewFoldsSpellings(t *testing.T) {
	storetest.OverviewFoldsSpellings(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewFoldsActionPadding(t *testing.T) {
	storetest.OverviewFoldsActionPadding(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreOverviewFoldsAlgorithmAliases(t *testing.T) {
	storetest.OverviewFoldsAlgorithmAliases(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreRuleOverheadNamesOnlyVisiblePolicies(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.RuleOverheadPolicyNames(t, store, "usr_admin", func(applicationID string, policyIDs []string) {
		samples := make([]control.RuleOverheadSample, len(policyIDs))
		for i, id := range policyIDs {
			samples[i] = control.RuleOverheadSample{BucketStart: time.Now(), ApplicationID: applicationID, EnvironmentID: "env_x", PolicyID: id, PolicyVersion: 1, RuleID: "rule", Hook: "sql", Executions: 1, TotalNS: 1}
		}
		if err := store.RecordRuleOverhead(t.Context(), samples); err != nil {
			t.Fatal(err)
		}
	})
}

func memoryTelemetry(store *control.MemoryStore) storetest.Telemetry {
	return storetest.Telemetry{
		Ingest: func(event control.SecurityEvent) error {
			_, err := store.IngestEvent(context.Background(), event)
			return err
		},
		Record: func(samples []control.RuleOverheadSample) error {
			return store.RecordRuleOverhead(context.Background(), samples)
		},
		Report: func(query control.ObservabilityQuery) (control.ObservabilityReport, error) {
			return store.Observability(context.Background(), query)
		},
	}
}

func TestMemoryStoreObservabilityDatasets(t *testing.T) {
	storetest.ObservabilityDatasets(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreObservabilityWindowsCutAtMilliseconds(t *testing.T) {
	storetest.ObservabilityWindowsCutAtMilliseconds(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreObservabilityWindowsBeforeTheEpoch(t *testing.T) {
	storetest.ObservabilityWindowsBeforeTheEpoch(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreDetectionLatencyQuantiles(t *testing.T) {
	storetest.DetectionLatencyQuantiles(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreRuleOverheadRowsAreOrderedCompletely(t *testing.T) {
	storetest.RuleOverheadRowsAreOrderedCompletely(t, memoryTelemetry(control.NewMemoryStore(time.Now)))
}

func TestMemoryStoreFleet(t *testing.T) {
	for name, check := range storetest.Fleet {
		t.Run(name, func(t *testing.T) { check(t, control.NewMemoryStore(time.Now), "usr_admin") })
	}
}

func TestMemoryStoreInconsistentAssignmentsAreUnavailable(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.InconsistentAssignmentsAreUnavailable(t, store, "usr_admin", map[string]storetest.Corruption{
		"emptied": store.EmptyPolicyVersion,
		"deleted": store.DeletePolicyVersion,
	})
}

func TestMemoryStoreOrganizationsKeepTheirAgents(t *testing.T) {
	storetest.OrganizationsKeepTheirAgents(t, control.NewMemoryStore(time.Now), control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuthorsAreRecordedAtWriteTime(t *testing.T) {
	store, admin := memoryAdmin(t)
	storetest.AuthorsAreRecordedAtWriteTime(t, store, admin, store.ChangeUserEmail)
}

func TestMemoryStoreMisplacedAgentsAreUnavailable(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.MisplacedAgentsAreUnavailable(t, store, "usr_admin", store.MoveAgent)
}

func TestMemoryStoreLastSeenNeverGoesBack(t *testing.T) {
	var now time.Time
	store := control.NewMemoryStore(func() time.Time { return now })
	storetest.LastSeenNeverGoesBack(t, store, "usr_admin", func(at time.Time) { now = at })
}

func TestMemoryStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range storetest.AlertScenarios {
		t.Run(name, func(t *testing.T) {
			clock := storetest.NewTickingClock()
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

func TestMemoryStoreLayersScopeSettings(t *testing.T) {
	storetest.ScopeSettingsLayering(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreSerializesConcurrentSettingsWrites(t *testing.T) {
	storetest.ConcurrentSettingsWrites(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreRecordsTheEditorOfSettings(t *testing.T) {
	storetest.SettingsEditorIsRecorded(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreKeepsOneSpellingOfTheDecisionEndpoint(t *testing.T) {
	storetest.SettingsEndpointIsCanonical(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditsSettingsWrites(t *testing.T) {
	storetest.SettingsWritesAreAudited(t, control.NewMemoryStore(time.Now), "usr_admin")
}
