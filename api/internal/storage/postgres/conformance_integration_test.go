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

func TestPostgresStoreFleet(t *testing.T) {
	for name, check := range storetest.Fleet {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			check(t, store, admin.UserID)
		})
	}
}

func TestPostgresStoreInconsistentAssignmentsAreUnavailable(t *testing.T) {
	store, admin := openScratchStore(t)
	exec := func(statement string, args ...any) {
		if _, err := store.db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A version can only go missing once the foreign keys that protect it are
	// gone, which only this scratch schema allows.
	exec(`DO $$
	DECLARE fk record;
	BEGIN
		FOR fk IN SELECT conname FROM pg_constraint
			WHERE conrelid = 'policy_assignments'::regclass AND confrelid = 'policy_versions'::regclass LOOP
			EXECUTE format('ALTER TABLE policy_assignments DROP CONSTRAINT %I', fk.conname);
		END LOOP;
	END $$`)
	storetest.InconsistentAssignmentsAreUnavailable(t, store, admin.UserID, map[string]storetest.Corruption{
		"emptied": func(policyID string, version int) {
			exec(`UPDATE policy_versions SET rules = '[]', rule_count = 0 WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
		"deleted": func(policyID string, version int) {
			exec(`DELETE FROM policy_versions WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
	})
}

func TestPostgresStoreOrganizationsKeepTheirAgents(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.OrganizationsKeepTheirAgents(t, store, inOrganization(t, store, "org_other"), admin.UserID)
}

func TestPostgresStoreMisplacedAgentsAreUnavailable(t *testing.T) {
	store, admin := openScratchStore(t)
	// Both foreign keys hold: the agents table was created with one to the
	// application and one to the environment, and none that ties them together.
	storetest.MisplacedAgentsAreUnavailable(t, store, admin.UserID, func(agentID string, environmentID string) {
		if _, err := store.db.ExecContext(t.Context(), `UPDATE agents SET environment_id = $2 WHERE id = $1`, agentID, environmentID); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPostgresStoreLastSeenNeverGoesBack(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.LastSeenNeverGoesBack(t, store, admin.UserID, func(at time.Time) { store.now = func() time.Time { return at } })
}

func TestPostgresStoreAuthorsAreRecordedAtWriteTime(t *testing.T) {
	store, admin := openScratchStore(t)
	exec := func(statement string, args ...any) {
		if _, err := store.db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	storetest.AuthorsAreRecordedAtWriteTime(t, store, admin,
		func(userID string, email string) { exec(`UPDATE users SET email = $2 WHERE id = $1`, userID, email) })
}

// TestPostgresStatusConstraintMeansWhatGoMeans checks the stored-status
// constraint against rows written behind the store's back: it holds what
// control.NormalizedStatus accepts and refuses what it refuses.
func TestPostgresStatusConstraintMeansWhatGoMeans(t *testing.T) {
	store, _ := openScratchStore(t)
	ctx := t.Context()
	if _, err := store.db.ExecContext(ctx, `INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
		VALUES ('agt_status', $1, $2, 'status', 'java', '1.0.0', 'online', now())`, defaultAppID, defaultEnvironmentID); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"\voffline\v", " ONLINE ", "\tdisabled\f", "vofflinev", "onl\u0130ne", "\u00a0online"} {
		_, err := store.db.ExecContext(ctx, `UPDATE agents SET status = $1 WHERE id = 'agt_status'`, status)
		_, goErr := control.CheckReportedStatus(status)
		if (err == nil) != (goErr == nil) {
			t.Errorf("status %q: database says %v, Go says %v", status, err, goErr)
		}
	}
}

// Leases and retry delays are kept on the database's clock, so time passes
// for them when the test moves them back; the store's own clock only orders
// what the test creates.
func TestPostgresStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range storetest.AlertScenarios {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			store.now = storetest.NewTickingClock().Now
			check(t, storetest.AlertHarness{Store: store, Actor: admin.UserID, Elapse: func(t *testing.T, d time.Duration) {
				t.Helper()
				if _, err := store.db.ExecContext(t.Context(), `
					UPDATE alert_deliveries
					SET lease_until = lease_until - $1::bigint * interval '1 microsecond',
						next_attempt_at = next_attempt_at - $1::bigint * interval '1 microsecond',
						dispatching_at = dispatching_at - $1::bigint * interval '1 microsecond'
				`, d.Microseconds()); err != nil {
					t.Fatal(err)
				}
			}, StoredDeliveries: func(t *testing.T, applicationID string) int {
				t.Helper()
				var stored int
				if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM alert_deliveries WHERE application_id = $1`, applicationID).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				return stored
			}, StoreEarlierRule: func(t *testing.T, rule control.AlertRule) string {
				t.Helper()
				// An earlier version does not know legacy_condition, so its
				// rules take the column's default.
				id := control.NewID("alr")
				if _, err := store.db.ExecContext(t.Context(), `
					INSERT INTO alert_rules (id, organization_id, application_id, name, enabled, event_type, severity, condition, target)
					VALUES ($1, $2, NULLIF($3, ''), $4, true, $5, $6, $7, $8)
				`, id, store.organizationID, rule.ApplicationID, rule.Name, rule.EventType, rule.Severity, rule.Condition, rule.Target); err != nil {
					t.Fatal(err)
				}
				return id
			}})
		})
	}
}

func TestPostgresStoreLayersScopeSettings(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ScopeSettingsLayering(t, store, adminID)
}

func TestPostgresStoreSerializesConcurrentSettingsWrites(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ConcurrentSettingsWrites(t, store, adminID)
}

func TestPostgresStoreKeepsOneSpellingOfTheDecisionEndpoint(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.SettingsEndpointIsCanonical(t, store, adminID)
}

func TestPostgresStoreAuditsSettingsWrites(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.SettingsWritesAreAudited(t, store, adminID)
}
