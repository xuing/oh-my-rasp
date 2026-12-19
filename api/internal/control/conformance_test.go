package control_test

import (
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

func TestMemoryStoreDefaultsAgentRuntime(t *testing.T) {
	storetest.AgentRegistrationDefaults(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreCreatesApplicationsAtomically(t *testing.T) {
	storetest.ApplicationCreationIsAtomic(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreKeepsADeletedApplicationsInventoryUntilCleanup(t *testing.T) {
	storetest.DeletedApplicationKeepsInventory(t, control.NewMemoryStore(time.Now), "usr_admin")
}
