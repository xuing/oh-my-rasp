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

func TestMemoryStoreEventFiltersSelectByOwnerAndDimension(t *testing.T) {
	storetest.EventFiltersSelectByOwnerAndDimension(t, control.NewMemoryStore(time.Now), "usr_admin")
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

func TestMemoryStoreCleanupWithoutAnalyticsKeepsWhatItPurges(t *testing.T) {
	storetest.CleanupWithoutAnalyticsKeepsWhatItPurges(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsKeepTheTimesStoresCanHold(t *testing.T) {
	storetest.EventsKeepTheTimesStoresCanHold(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventDeletersAreRecordedAsTheyWere(t *testing.T) {
	storetest.EventDeletersAreRecordedAsTheyWere(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventBatchesAreJudgedAgainstTheActorAsTheyAre(t *testing.T) {
	storetest.EventBatchesAreJudgedAgainstTheActorAsTheyAre(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsOfADeletedApplicationShowNoAgent(t *testing.T) {
	storetest.EventsOfADeletedApplicationShowNoAgent(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventTimeBoundsMeanTheSameInBothStores(t *testing.T) {
	storetest.EventTimeBoundsMeanTheSameInBothStores(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventHookFacetsKeepTheBusiestHooks(t *testing.T) {
	storetest.EventHookFacetsKeepTheBusiestHooks(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsAreCopiedInAndOut(t *testing.T) {
	storetest.EventsAreCopiedInAndOut(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreEventsKeepTheSeverityTheAgentReported(t *testing.T) {
	storetest.EventsKeepTheSeverityTheAgentReported(t, control.NewMemoryStore(time.Now), "usr_admin")
}
