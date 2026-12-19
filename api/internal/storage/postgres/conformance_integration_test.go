package postgres

import (
	"testing"
	"time"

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
			exec(`UPDATE policy_versions SET rules = '[]', rule_count = 0 WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
		"deleted": func(policyID string, version int) {
			exec(`DELETE FROM policy_versions WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
	})
}

func TestPostgresStoreOrganizationsKeepTheirAgents(t *testing.T) {
	store, adminID := openFreshStore(t)
	storetest.OrganizationsKeepTheirAgents(t, store, inOrganization(t, store, "org_other"), adminID)
}

func TestPostgresStoreMisplacedAgentsAreUnavailable(t *testing.T) {
	store, adminID := openFreshStore(t)
	// Both foreign keys hold: the agents table was created with one to the
	// application and one to the environment, and none that ties them together.
	storetest.MisplacedAgentsAreUnavailable(t, store, adminID, func(agentID string, environmentID string) {
		if _, err := store.db.ExecContext(t.Context(), `UPDATE agents SET environment_id = $2 WHERE id = $1`, agentID, environmentID); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPostgresStoreLastSeenNeverGoesBack(t *testing.T) {
	store, adminID := openFreshStore(t)
	storetest.LastSeenNeverGoesBack(t, store, adminID, func(at time.Time) { store.now = func() time.Time { return at } })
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

// TestPostgresStatusConstraintMeansWhatGoMeans checks the stored-status
// constraint against rows written behind the store's back: it holds what
// control.NormalizedStatus accepts and refuses what it refuses.
func TestPostgresStatusConstraintMeansWhatGoMeans(t *testing.T) {
	store, _ := openFreshStore(t)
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
