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
	checks := &storetest.PasswordChecks{}
	storetest.MalformedSignInEmails(t, store.WithPasswordCheck(checks.Check), checks, adminID)
}

func TestPostgresStoreNamesAnAccountByItsKey(t *testing.T) {
	store, adminID := openSeededStore(t)
	checks := &storetest.PasswordChecks{}
	storetest.AccountIdentity(t, store.WithPasswordCheck(checks.Check), checks, adminID)
}

func TestPostgresStoreRefusesAccountEmailsWithControlCharacters(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AccountEmailsHoldNoControlCharacters(t, store, adminID)
}
