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

func TestPostgresStoreDependencyInventory(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.DependencyInventory(t, store, adminID)
}

func TestPostgresStoreBaselineFindings(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.BaselineFindings(t, store, adminID)
}
