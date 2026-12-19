package control_test

import (
	"runtime"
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
	// A remainder below a microsecond is what the store drops on writing.
	instant := time.Date(2026, 12, 19, 12, 0, 0, 123_456_789, time.UTC)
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

// Reading a page or an export of a long audit history allocates in proportion
// to what it returns, not to how many entries match: a million entries must
// not be copied and sorted to show the newest fifty.
func TestMemoryStoreAuditReadsAllocateInProportionToTheirLimit(t *testing.T) {
	const history = 200_000
	store := control.NewMemoryStore(time.Now)
	newest := store.FillAuditLogsForTest(history, "history.test")
	allocated := func(read func()) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		read()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	filter := control.AuditFilter{Action: "history.test"}
	var page control.AuditPage
	var err error
	// An entry with its details costs about a kilobyte to copy; the whole
	// history would cost two hundred megabytes.
	if used := allocated(func() { page, err = store.ListAuditLogs(t.Context(), filter, nil, 50) }); used > 512<<10 {
		t.Errorf("a page of 50 from %d entries allocated %d bytes", history, used)
	}
	if err != nil || len(page.Items) != 50 || page.Items[0].Resource != newest || page.Next == nil {
		t.Fatalf("expected the newest fifty and a next page, got %d items starting %q next %v (%v)", len(page.Items), page.Items[0].Resource, page.Next, err)
	}
	var export control.AuditExport
	if used := allocated(func() { export, err = store.ExportAuditLogs(t.Context(), filter, 1000) }); used > 8<<20 {
		t.Errorf("an export of 1000 from %d entries allocated %d bytes", history, used)
	}
	if err != nil || !export.Truncated() {
		t.Fatalf("expected a truncated export (%v)", err)
	}
	var last string
	count := 0
	for entry, err := range export.Entries() {
		if err != nil {
			t.Fatal(err)
		}
		last = entry.Resource
		count++
	}
	if count != 1000 || last != "fill-000000999" {
		t.Fatalf("expected the newest thousand ending at fill-000000999, got %d ending at %q", count, last)
	}
}

func TestMemoryStoreSystemSettingsNameOneActorPerChange(t *testing.T) {
	store := control.NewMemoryStore(time.Now)
	storetest.SystemSettingsNameOneActorPerChange(t, store, "usr_admin", func(_ *testing.T, userID string) { store.DeleteUserForTest(userID) })
}
