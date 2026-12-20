package postgres

import (
	"iter"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func deleteUserRow(store *Store) func(*testing.T, string) {
	return func(t *testing.T, userID string) {
		t.Helper()
		if _, err := store.db.ExecContext(t.Context(), `DELETE FROM users WHERE id = $1`, userID); err != nil {
			t.Fatalf("delete user: %v", err)
		}
	}
}

func TestPostgresStoreAuditListFilters(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.AuditListFilters(t, store, admin)
}

func TestPostgresStoreAuditPagesAreStableUnderInserts(t *testing.T) {
	store, admin := openSeededStore(t)
	storetest.AuditPagesAreStableUnderInserts(t, store, admin)
}

func TestPostgresStoreAuditPagesBreakTiesById(t *testing.T) {
	// A remainder below a microsecond is what the store drops on writing.
	instant := time.Date(2026, 12, 19, 12, 0, 0, 123_456_789, time.UTC)
	store, admin := openScratchStoreWith(t, func() time.Time { return instant }, integrationAdminPassword)
	storetest.AuditPagesBreakTiesById(t, store, admin)
}

func TestPostgresStoreAuditExportHoldsTheNewestUpToItsLimit(t *testing.T) {
	store, admin := openSeededStore(t)
	storetest.AuditExportHoldsTheNewestUpToItsLimit(t, store, admin)
}

func TestPostgresStoreAuditEntriesResolveById(t *testing.T) {
	store, admin := openSeededStore(t)
	storetest.AuditEntriesResolveById(t, store, admin)
}

func TestPostgresStoreAuditActorsAreRecordedAsTheyWere(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.AuditActorsAreRecordedAsTheyWere(t, store, admin, deleteUserRow(store))
}

func TestPostgresStoreAuditEntriesCarryNothingTheCallerCanChange(t *testing.T) {
	store, admin := openSeededStore(t)
	storetest.AuditEntriesCarryNothingTheCallerCanChange(t, store, admin)
}

func TestPostgresStoreAuditRecordsSignInsAndNotAgents(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.AuditRecordsSignInsAndNotAgents(t, store, admin)
}

func TestPostgresStoreSystemSettingsChangeOnlyWhatTheyName(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.SystemSettingsChangeOnlyWhatTheyName(t, store, admin)
}

func TestPostgresStoreSystemSettingsRefuseInvalidValues(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.SystemSettingsRefuseInvalidValues(t, store, admin)
}

func TestPostgresStoreSystemSettingsRecordWhoChangedThem(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.SystemSettingsRecordWhoChangedThem(t, store, admin, deleteUserRow(store))
}

// An export decides whether it is truncated from a count and then reads its
// rows, and both must be of the same log: an entry recorded while the export
// is being read is in neither.
func TestPostgresStoreAuditExportCountsAndReadsOneSnapshot(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	record := func(resource string) {
		t.Helper()
		if err := store.RecordAuditLog(admin.In(ctx), "snapshot.test", resource, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	for _, resource := range []string{"one", "two", "three"} {
		record(resource)
	}
	export, err := store.ExportAuditLogs(ctx, control.AuditFilter{Action: "snapshot.test"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer export.Close()
	next, stop := iter.Pull2(export.Entries())
	defer stop()
	entry, err, _ := next()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{entry.Resource}
	record("four")
	for {
		entry, err, more := next()
		if !more {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, entry.Resource)
	}
	if want := []string{"three", "two", "one"}; !slices.Equal(got, want) || export.Truncated() {
		t.Fatalf("expected the rows of the log the count saw, untruncated, got %v (truncated %v)", got, export.Truncated())
	}
}

func TestPostgresStoreSystemSettingsNameOneActorPerChange(t *testing.T) {
	store, admin := openScratchStore(t)
	storetest.SystemSettingsNameOneActorPerChange(t, store, admin)
}
