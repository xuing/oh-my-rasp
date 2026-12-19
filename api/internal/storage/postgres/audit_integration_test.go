package postgres

import (
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// openScratchSeededStore is a store on a database of its own, seeded, for
// tests that need nothing else in it: a singleton setting, a clock that does
// not move.
func openScratchSeededStore(t *testing.T, now func() time.Time) (*Store, string) {
	t.Helper()
	store := must(NewStore(openScratchDB(t), now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, defaultAdminID
}

func deleteUserRow(store *Store) func(*testing.T, string) {
	return func(t *testing.T, userID string) {
		t.Helper()
		if _, err := store.db.ExecContext(t.Context(), `DELETE FROM users WHERE id = $1`, userID); err != nil {
			t.Fatalf("delete user: %v", err)
		}
	}
}

func TestPostgresStoreAuditListFilters(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditListFilters(t, store, adminID)
}

func TestPostgresStoreAuditPagesAreStableUnderInserts(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditPagesAreStableUnderInserts(t, store, adminID)
}

func TestPostgresStoreAuditPagesBreakTiesById(t *testing.T) {
	// A remainder below a microsecond is what the store drops on writing.
	instant := time.Date(2026, 12, 19, 12, 0, 0, 123_456_789, time.UTC)
	store, adminID := openScratchSeededStore(t, func() time.Time { return instant })
	storetest.AuditPagesBreakTiesById(t, store, adminID)
}

func TestPostgresStoreAuditExportHoldsTheNewestUpToItsLimit(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditExportHoldsTheNewestUpToItsLimit(t, store, adminID)
}

func TestPostgresStoreAuditEntriesResolveById(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditEntriesResolveById(t, store, adminID)
}

func TestPostgresStoreAuditActorsAreRecordedAsTheyWere(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditActorsAreRecordedAsTheyWere(t, store, adminID, deleteUserRow(store))
}

func TestPostgresStoreAuditEntriesCarryNothingTheCallerCanChange(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditEntriesCarryNothingTheCallerCanChange(t, store, adminID)
}

func TestPostgresStoreAuditRecordsSignInsAndNotAgents(t *testing.T) {
	store, adminID := openSeededStore(t)
	storetest.AuditRecordsSignInsAndNotAgents(t, store, adminID)
}

func TestPostgresStoreSystemSettingsChangeOnlyWhatTheyName(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	storetest.SystemSettingsChangeOnlyWhatTheyName(t, store, adminID)
}

func TestPostgresStoreSystemSettingsRefuseInvalidValues(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	storetest.SystemSettingsRefuseInvalidValues(t, store, adminID)
}

func TestPostgresStoreSystemSettingsRecordWhoChangedThem(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	storetest.SystemSettingsRecordWhoChangedThem(t, store, adminID, deleteUserRow(store))
}

// An export decides whether it is truncated from a count and then reads its
// rows, and both must be of the same log: an entry recorded between the two
// queries is in neither. The test opens the snapshot as an export does, counts,
// records another entry on another connection, and then reads the rows.
func TestPostgresStoreAuditExportCountsAndReadsOneSnapshot(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	ctx := t.Context()
	record := func(resource string) {
		t.Helper()
		if err := store.RecordAuditLog(ctx, adminID, "snapshot.test", resource, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	for _, resource := range []string{"one", "two", "three"} {
		record(resource)
	}
	tx, err := store.beginExportSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	conditions, args := auditWhere(control.AuditFilter{Action: "snapshot.test"}, nil)
	matching, err := countMatchingAuditLogs(ctx, tx, conditions, args, 3)
	if err != nil || matching != 3 {
		t.Fatalf("expected the count to find the three entries, got %d (%v)", matching, err)
	}
	record("four")
	rows, err := tx.QueryContext(ctx, selectAuditLogs(conditions, 3), args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		entry, err := scanAuditLog(rows)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, entry.Resource)
	}
	if want := []string{"three", "two", "one"}; !slices.Equal(got, want) {
		t.Fatalf("expected the rows of the log the count saw, got %v want %v", got, want)
	}
}

func TestPostgresStoreSystemSettingsNameOneActorPerChange(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	storetest.SystemSettingsNameOneActorPerChange(t, store, adminID, deleteUserRow(store))
}

// A change names its actor once. If the account is renamed after the change
// has read it and before its audit entry is written, the settings row and the
// entry still say the same name. The test holds the audit table as another
// session would, observes the change wait to write its entry in Postgres, and
// renames the account then.
func TestPostgresStoreSystemSettingsAndTheirAuditEntryNameTheSameActor(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	ctx := t.Context()
	ada, err := store.CreateUser(ctx, adminID, control.User{Name: "Ada", Email: "ada@example.test", Roles: []control.Role{control.RoleAdmin}}, "settings-password-1")
	if err != nil {
		t.Fatal(err)
	}
	holder, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(ctx, `LOCK TABLE audit_logs IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	url := "https://ada.example.test"
	done := make(chan error, 1)
	go func() {
		_, err := store.UpdateSystemSettings(ctx, ada.ID, control.SystemSettingsChange{PublicURL: control.SettingChange{Set: &url}})
		done <- err
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting int
		if err := store.db.QueryRowContext(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%INSERT INTO audit_logs%' AND pid <> pg_backend_pid()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the change never waited to write its audit entry")
		}
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE users SET name = 'Grace' WHERE id = $1`, ada.ID); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	settings, err := store.GetSystemSettings(ctx)
	if err != nil || settings.UpdatedBy == nil {
		t.Fatalf("read: %+v (%v)", settings, err)
	}
	page, err := store.ListAuditLogs(ctx, control.AuditFilter{Action: "system_settings.update", ActorID: ada.ID}, nil, 1)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected the change's audit entry, got %v (%v)", page.Items, err)
	}
	if *settings.UpdatedBy != page.Items[0].Actor || settings.UpdatedBy.Name != "Ada" {
		t.Fatalf("expected the row and the entry to name the same actor as the change read it, got %+v and %+v", *settings.UpdatedBy, page.Items[0].Actor)
	}
}

// Two administrators changing different settings both keep their change. The
// second change waits for the first one's row lock before it reads the
// settings, so what it writes starts from what the first one wrote. The test
// holds the row as the first administrator does and observes the second one
// wait in Postgres.
func TestPostgresStoreSettingsMembersNeverLost(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	ctx := t.Context()
	set := func(value string) control.SettingChange { return control.SettingChange{Set: &value} }
	if _, err := store.UpdateSystemSettings(ctx, adminID, control.SystemSettingsChange{PublicURL: set("https://first.example.test")}); err != nil {
		t.Fatal(err)
	}
	holder, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.ExecContext(ctx, `SELECT 1 FROM organization_settings WHERE organization_id = $1 FOR UPDATE`, store.organizationID); err != nil {
		t.Fatal(err)
	}
	type result struct {
		settings control.SystemSettings
		err      error
	}
	done := make(chan result, 1)
	go func() {
		settings, err := store.UpdateSystemSettings(ctx, adminID, control.SystemSettingsChange{PublicURL: set("https://second.example.test")})
		done <- result{settings, err}
	}()
	// The second change is waiting on the lock the first one holds.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting int
		if err := store.db.QueryRowContext(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%organization_settings%' AND pid <> pg_backend_pid()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second change never waited on the settings row")
		}
	}
	// The first administrator's change of the other member commits.
	if _, err := holder.ExecContext(ctx, `UPDATE organization_settings SET agent_minimum_version = '3.0.0' WHERE organization_id = $1`, store.organizationID); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || got.settings.PublicURL != "https://second.example.test" || got.settings.AgentMinimumVersion != "3.0.0" {
		t.Fatalf("expected the second change to keep the version the first one wrote, got %+v (%v)", got.settings, got.err)
	}
	if read, err := store.GetSystemSettings(ctx); err != nil || read.AgentMinimumVersion != "3.0.0" || read.PublicURL != "https://second.example.test" {
		t.Fatalf("expected both changes stored, got %+v (%v)", read, err)
	}
}

// The first changes an installation ever sees may arrive together, when there
// is no settings row yet to lock. Whatever the interleaving, the outcome is one
// a serial order produces, and the audit entries chain like the changes do:
// different members both survive and each entry says only its own; the same
// member ends as the later change and its entry says it replaced the earlier.
func TestPostgresStoreFirstEverConcurrentSettingsChangesHaveSerialOutcomes(t *testing.T) {
	store, adminID := openScratchSeededStore(t, time.Now)
	ctx := t.Context()
	set := func(value string) control.SettingChange { return control.SettingChange{Set: &value} }
	run := func(a, b control.SystemSettingsChange) []control.AuditLog {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, `DELETE FROM organization_settings`); err != nil {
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
				_, err := store.UpdateSystemSettings(ctx, adminID, c)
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
