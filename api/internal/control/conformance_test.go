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

func TestMemoryStoreComparesAPasswordForMalformedSignInEmails(t *testing.T) {
	checks := &storetest.PasswordChecks{}
	storetest.MalformedSignInEmails(t, control.NewMemoryStore(time.Now).WithPasswordCheck(checks.Check), checks, "usr_admin")
}

func TestMemoryStoreNamesAnAccountByItsKey(t *testing.T) {
	checks := &storetest.PasswordChecks{}
	storetest.AccountIdentity(t, control.NewMemoryStore(time.Now).WithPasswordCheck(checks.Check), checks, "usr_admin")
}

func TestMemoryStoreRefusesAccountEmailsWithControlCharacters(t *testing.T) {
	storetest.AccountEmailsHoldNoControlCharacters(t, control.NewMemoryStore(time.Now), "usr_admin")
}
