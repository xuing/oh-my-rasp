package postgres

import (
	"testing"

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
	store, adminID := openScratchStore(t)
	storetest.DeletedApplicationKeepsInventory(t, store, adminID)
}
