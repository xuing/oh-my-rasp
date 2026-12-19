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
	storetest.InconsistentAssignmentsAreUnavailable(t, store, adminID, map[string]storetest.Corruption{
		"emptied": func(policyID string, version int) {
			exec(`UPDATE policy_versions SET rules = '[]' WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
		"deleted": func(policyID string, version int) {
			exec(`DELETE FROM policy_versions WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
	})}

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
