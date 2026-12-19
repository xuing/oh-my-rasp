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

func TestMemoryStoreBrowsesEventsNewestFirst(t *testing.T) {
	storetest.EventsBrowseNewestFirst(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventFacetsCountWhatTheListSelects(t *testing.T) {
	storetest.EventFacetsCountWhatTheListSelects(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventRecycleBin(t *testing.T) {
	storetest.EventRecycleBin(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStorePurgedEventsStayPurgedOnReplay(t *testing.T) {
	storetest.PurgedEventsStayPurgedOnReplay(t, control.NewMemoryStore(time.Now), "usr_admin")
}
