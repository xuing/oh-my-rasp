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
	storetest.SystemSettingsNameOneActorPerChange(t, store, admin, deleteUserRow(store))
}

// The first changes an installation ever sees may arrive together, when there
// is no settings row yet to lock. Whatever the interleaving, the outcome is one
// a serial order produces, and the audit entries chain like the changes do:
// different members both survive and each entry says only its own; the same
// member ends as the later change and its entry says it replaced the earlier.
func TestPostgresStoreFirstEverConcurrentSettingsChangesHaveSerialOutcomes(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	set := func(value string) control.SettingChange { return control.SettingChange{Set: &value} }
	run := func(a, b control.SystemSettingsChange) []control.AuditLog {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, `DELETE FROM installation_settings`); err != nil {
			t.Fatal(err)
		}
		before, err := store.ListAuditLogs(ctx, control.AuditFilter{Action: "system_settings.update"}, nil, control.MaxAuditPageSize)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		errs := make(chan error, 2)
		for _, c := range []control.SystemSettingsChange{a, b} {
			go func() {
				<-start
				_, err := store.UpdateSystemSettings(admin.In(ctx), c)
				errs <- err
			}()
		}
		close(start)
		for range 2 {
			if err := <-errs; err != nil {
				t.Fatalf("a concurrent first change failed: %v", err)
			}
		}
		after, err := store.ListAuditLogs(ctx, control.AuditFilter{Action: "system_settings.update"}, nil, control.MaxAuditPageSize)
		if err != nil {
			t.Fatal(err)
		}
		return after.Items[:len(after.Items)-len(before.Items)]
	}
	moved := func(entry control.AuditLog, member string) (from, to any) {
		t.Helper()
		change, _ := entry.Details[member].(map[string]any)
		if change == nil || len(entry.Details) != 1 {
			t.Fatalf("expected the entry to describe only %s, got %v", member, entry.Details)
		}
		return change["from"], change["to"]
	}
	for range 25 {
		entries := run(
			control.SystemSettingsChange{PublicURL: set("https://a.example.test")},
			control.SystemSettingsChange{AgentMinimumVersion: set("2.0.0")})
		settings, err := store.GetSystemSettings(ctx)
		if err != nil || settings.PublicURL != "https://a.example.test" || settings.AgentMinimumVersion != "2.0.0" || len(entries) != 2 {
			t.Fatalf("expected both members and an entry for each, got %+v with %d entries (%v)", settings, len(entries), err)
		}
		for _, entry := range entries {
			if _, isURL := entry.Details["public_url"]; isURL {
				if from, to := moved(entry, "public_url"); from != nil || to != "https://a.example.test" {
					t.Fatalf("expected the URL entry to say unset to the URL, got %v to %v", from, to)
				}
			} else if from, to := moved(entry, "agent_minimum_version"); from != nil || to != "2.0.0" {
				t.Fatalf("expected the version entry to say unset to the version, got %v to %v", from, to)
			}
		}

		entries = run(
			control.SystemSettingsChange{PublicURL: set("https://a.example.test")},
			control.SystemSettingsChange{PublicURL: set("https://b.example.test")})
		settings, err = store.GetSystemSettings(ctx)
		if err != nil || len(entries) != 2 {
			t.Fatalf("expected an entry for each change, got %d (%v)", len(entries), err)
		}
		// The first change found the member unset; the second found what the
		// first wrote and replaced it, and what it wrote is what is stored.
		first, second := entries[0], entries[1]
		if from, _ := moved(first, "public_url"); from != nil {
			first, second = second, first
		}
		firstFrom, firstTo := moved(first, "public_url")
		secondFrom, secondTo := moved(second, "public_url")
		if firstFrom != nil || secondFrom != firstTo || secondTo != settings.PublicURL || firstTo == secondTo {
			t.Fatalf("expected the entries to chain unset to %v to %v, got %v to %v then %v to %v", firstTo, settings.PublicURL, firstFrom, firstTo, secondFrom, secondTo)
		}
	}
}
