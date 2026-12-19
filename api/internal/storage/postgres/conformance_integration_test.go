package postgres

import (
	"testing"
	"time"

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

func TestPostgresStoreBrowsesEventsNewestFirst(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsBrowseNewestFirst(t, store, adminID)
}

func TestPostgresStoreEventFiltersSelectByOwnerAndDimension(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventFiltersSelectByOwnerAndDimension(t, store, adminID)
}

func TestPostgresStoreEventFacetsCountWhatTheListSelects(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventFacetsCountWhatTheListSelects(t, store, adminID)
}

func TestPostgresStoreEventRecycleBin(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventRecycleBin(t, store, adminID)
}

func TestPostgresStorePurgedEventsStayPurgedOnReplay(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.PurgedEventsStayPurgedOnReplay(t, store, adminID)
}

func TestPostgresStoreCleanupWithoutAnalyticsKeepsWhatItPurges(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.CleanupWithoutAnalyticsKeepsWhatItPurges(t, store, adminID)
}

func TestPostgresStoreEventBatchesAreJudgedAgainstTheActorAsTheyAre(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventBatchesAreJudgedAgainstTheActorAsTheyAre(t, store, adminID)
}

func TestPostgresStoreEventsKeepTheTimesStoresCanHold(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsKeepTheTimesStoresCanHold(t, store, adminID)
}

func TestPostgresStoreEventDeletersAreRecordedAsTheyWere(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventDeletersAreRecordedAsTheyWere(t, store, adminID)
}

func TestPostgresStoreEventsOfADeletedApplicationShowNoAgent(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsOfADeletedApplicationShowNoAgent(t, store, adminID)
}

func TestPostgresStoreEventTimeBoundsMeanTheSameInBothStores(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventTimeBoundsMeanTheSameInBothStores(t, store, adminID)
}

func TestPostgresStoreEventHookFacetsKeepTheBusiestHooks(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventHookFacetsKeepTheBusiestHooks(t, store, adminID)
}

func TestPostgresStoreEventsAreCopiedInAndOut(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsAreCopiedInAndOut(t, store, adminID)
}

func TestPostgresStoreEventsKeepTheSeverityTheAgentReported(t *testing.T) {
	store, adminID := openIsolatedStore(t, time.Now)
	storetest.EventsKeepTheSeverityTheAgentReported(t, store, adminID)
}
