package postgres

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// holdApplication starts a transaction that holds the application's row the
// way a settings write does, and returns it with its backend's pid.
func holdApplication(t *testing.T, store *Store, appID string) (*sql.Tx, int) {
	t.Helper()
	ctx := t.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	var pid int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, appID); err != nil {
		t.Fatal(err)
	}
	return tx, pid
}

// waitUntilBlockedBy waits until some session waits on a lock pid holds.
func waitUntilBlockedBy(t *testing.T, store *Store, pid int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the settings write never waited for the transaction holding the application")
}

func requireStaleRevision(t *testing.T, err error) {
	t.Helper()
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Field != "/expected_revision" {
		t.Fatalf("expected a conflict on /expected_revision, got %v", err)
	}
}

// A write that loaded revision 1 waits while another writer holds the
// application and moves the settings to revision 2; once that writer commits,
// the waiting write must see revision 2 and be refused, not overwrite the
// other writer's change with fields merged from what it loaded.
func TestPostgresSettingsWriteAfterAConcurrentWriterIsStale(t *testing.T) {
	store, adminID := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Settings race " + control.NewID("race")})
	if err != nil {
		t.Fatal(err)
	}
	scope := control.SettingsScope{ApplicationID: app.ID}
	enforce, monitor := "enforce", "monitor"
	if _, err := store.UpdateScopeSettings(ctx, adminID, scope, control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: &enforce}}); err != nil {
		t.Fatal(err)
	}

	other, pid := holdApplication(t, store, app.ID)
	if _, err := other.ExecContext(ctx, `UPDATE protection_settings SET allowlist_enabled = true, revision = revision + 1 WHERE application_id = $1 AND environment_id IS NULL`, app.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := store.UpdateScopeSettings(ctx, adminID, scope, control.SettingsPatch{ExpectedRevision: "1", Hardening: &control.HardeningFields{Mode: &monitor}})
		done <- err
	}()
	waitUntilBlockedBy(t, store, pid)
	if err := other.Commit(); err != nil {
		t.Fatal(err)
	}
	requireStaleRevision(t, <-done)

	settings, err := store.ScopeSettings(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Revision != "2" || settings.Effective.Hardening.Mode != "enforce" || !settings.Effective.Allowlist.Enabled {
		t.Fatalf("expected the other writer's revision 2 to stand, got %q %+v", settings.Revision, settings.Effective)
	}
}

// An environment's revision covers its application's settings: an
// environment write that waits while the application's settings are created
// must be refused once they commit, though it writes a different row.
func TestPostgresEnvironmentSettingsWriteAfterAnApplicationWriteIsStale(t *testing.T) {
	store, adminID := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Settings race " + control.NewID("race")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(ctx, adminID, app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	scope := control.SettingsScope{ApplicationID: app.ID, EnvironmentID: env.ID}

	other, pid := holdApplication(t, store, app.ID)
	if _, err := other.ExecContext(ctx, `INSERT INTO protection_settings (application_id, hardening_mode, revision) VALUES ($1, 'enforce', 1)`, app.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		off := false
		_, err := store.UpdateScopeSettings(ctx, adminID, scope, control.SettingsPatch{ExpectedRevision: "0.0", Hardening: &control.HardeningFields{BlockProcessExecution: &off}})
		done <- err
	}()
	waitUntilBlockedBy(t, store, pid)
	if err := other.Commit(); err != nil {
		t.Fatal(err)
	}
	requireStaleRevision(t, <-done)

	settings, err := store.ScopeSettings(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Revision != "1.0" || len(settings.Own.Names()) != 0 {
		t.Fatalf("expected the environment untouched at revision 1.0, got %q %+v", settings.Revision, settings.Own)
	}
}
