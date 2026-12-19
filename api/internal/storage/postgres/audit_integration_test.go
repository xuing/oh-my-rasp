package postgres

import (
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
	instant := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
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
