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
	storetest.MalformedSignInEmails(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreRefusesAccountEmailsWithControlCharacters(t *testing.T) {
	storetest.AccountEmailsHoldNoControlCharacters(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreLayersScopeSettings(t *testing.T) {
	storetest.ScopeSettingsLayering(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreSerializesConcurrentSettingsWrites(t *testing.T) {
	storetest.ConcurrentSettingsWrites(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreRecordsTheEditorOfSettings(t *testing.T) {
	storetest.SettingsEditorIsRecorded(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreKeepsOneSpellingOfTheDecisionEndpoint(t *testing.T) {
	storetest.SettingsEndpointIsCanonical(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditsSettingsWrites(t *testing.T) {
	storetest.SettingsWritesAreAudited(t, control.NewMemoryStore(time.Now), "usr_admin")
}
