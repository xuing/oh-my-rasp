package postgres

import (
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/httpapi"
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

func TestPostgresStoreAlertRulesAndDeliveries(t *testing.T) {
	for name, check := range storetest.AlertScenarios {
		t.Run(name, func(t *testing.T) {
			store, adminID := openScratchStore(t)
			check(t, store, adminID)
		})
	}
}

func TestPostgresStoreNeverSendsACancelledAlertDelivery(t *testing.T) {
	store, adminID := openScratchStore(t)
	worker := httpapi.NewAlertDeliveryWorker(store, nil, httpapi.AlertDeliveryWorkerOptions{AllowPrivateTargets: true})
	storetest.AlertCancelledDeliveryIsNeverSent(t, store, adminID, worker.ProcessOnce)
}
