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

func TestMemoryStoreListsApplicationsWithoutSecrets(t *testing.T) {
	storetest.ApplicationListOmitsSecrets(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	storetest.AgentRegistrationNeedsEnvironment(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreResourceOwnersByPrimaryKey(t *testing.T) {
	storetest.ResourceOwnersByPrimaryKey(t, control.NewMemoryStore(time.Now), "usr_admin")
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
	store := control.NewMemoryStore(time.Now)
	storetest.AuthorsAreRecordedAtWriteTime(t, store, "usr_admin", store.ChangeUserEmail, store.RemoveUser)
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
