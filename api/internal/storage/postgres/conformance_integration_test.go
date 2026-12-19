package postgres

import (
	"context"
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
		for _, statement := range []string{`DELETE FROM alert_deliveries WHERE application_id = $1`, `DELETE FROM event_ingest_outbox WHERE application_id = $1`} {
			if _, err := store.db.ExecContext(context.Background(), statement, applicationID); err != nil {
				t.Errorf("clean up: %v", err)
			}
		}
	})
	applicationID = scenario()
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
