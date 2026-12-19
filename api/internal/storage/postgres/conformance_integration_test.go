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

func TestPostgresStoreComparesAPasswordForMalformedSignInEmails(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.MalformedSignInEmails(t, store, adminID)
}

func TestPostgresStoreRefusesAccountEmailsWithControlCharacters(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AccountEmailsHoldNoControlCharacters(t, store, adminID)
}

func TestPostgresStoreLayersScopeSettings(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ScopeSettingsLayering(t, store, adminID)
}

func TestPostgresStoreSerializesConcurrentSettingsWrites(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.ConcurrentSettingsWrites(t, store, adminID)
}

func TestPostgresStoreKeepsOneSpellingOfTheDecisionEndpoint(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.SettingsEndpointIsCanonical(t, store, adminID)
}

func TestPostgresStoreAuditsSettingsWrites(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.SettingsWritesAreAudited(t, store, adminID)
}
