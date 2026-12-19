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

func TestPostgresStoreFleet(t *testing.T) {
	for name, check := range storetest.Fleet {
		t.Run(name, func(t *testing.T) {
			store, adminID := openFreshStore(t)
			check(t, store, adminID)
		})
	}
}

func TestPostgresStoreInconsistentAssignmentsAreUnavailable(t *testing.T) {
	store, adminID := openFreshStore(t)
	storetest.InconsistentAssignmentsAreUnavailable(t, store, adminID, func(policyID string, version int) {
		if _, err := store.db.ExecContext(t.Context(), `UPDATE policy_versions SET rules = '[]' WHERE policy_id = $1 AND version = $2`, policyID, version); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPostgresStoreOrganizationsKeepTheirAgents(t *testing.T) {
	store, adminID := openFreshStore(t)
	storetest.OrganizationsKeepTheirAgents(t, store, inOrganization(t, store, "org_other"), adminID)
}

func TestPostgresStoreAuthorsAreRecordedAtWriteTime(t *testing.T) {
	store, adminID := openFreshStore(t)
	exec := func(statement string, args ...any) {
		if _, err := store.db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	storetest.AuthorsAreRecordedAtWriteTime(t, store, adminID,
		func(userID string, email string) { exec(`UPDATE users SET email = $2 WHERE id = $1`, userID, email) },
		func(userID string) { exec(`DELETE FROM users WHERE id = $1`, userID) })
}
