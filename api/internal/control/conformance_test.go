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

func TestMemoryStoreAuditListFilters(t *testing.T) {
	storetest.AuditListFilters(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditPagesAreStableUnderInserts(t *testing.T) {
	storetest.AuditPagesAreStableUnderInserts(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditPagesBreakTiesById(t *testing.T) {
	instant := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	storetest.AuditPagesBreakTiesById(t, control.NewMemoryStore(func() time.Time { return instant }), "usr_admin")
}

func TestMemoryStoreAuditExportHoldsTheNewestUpToItsLimit(t *testing.T) {
	storetest.AuditExportHoldsTheNewestUpToItsLimit(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditEntriesResolveById(t *testing.T) {
	storetest.AuditEntriesResolveById(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditActorsAreRecordedAsTheyWere(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.AuditActorsAreRecordedAsTheyWere(t, store, "usr_admin", func(_ *testing.T, userID string) { store.DeleteUserForTest(userID) })
}

func TestMemoryStoreAuditEntriesCarryNothingTheCallerCanChange(t *testing.T) {
	storetest.AuditEntriesCarryNothingTheCallerCanChange(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreAuditRecordsSignInsAndNotAgents(t *testing.T) {
	storetest.AuditRecordsSignInsAndNotAgents(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreSystemSettingsChangeOnlyWhatTheyName(t *testing.T) {
	storetest.SystemSettingsChangeOnlyWhatTheyName(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreSystemSettingsRefuseInvalidValues(t *testing.T) {
	storetest.SystemSettingsRefuseInvalidValues(t, control.NewMemoryStore(time.Now), "usr_admin")
}

func TestMemoryStoreSystemSettingsRecordWhoChangedThem(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.SystemSettingsRecordWhoChangedThem(t, store, "usr_admin", func(_ *testing.T, userID string) { store.DeleteUserForTest(userID) })
}
