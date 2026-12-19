package postgres

import (
	"os"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// What a settings write recorded is history: changing a user's email or
// deleting the user must not change who is shown as the editor.
func TestPostgresSettingsKeepTheEditorOfAChangedOrDeletedUser(t *testing.T) {
	store, adminID := openSeededStore(t)
	scope, editor := storetest.SettingsEditorIsRecorded(t, store, adminID)
	ctx := t.Context()
	requireEditor := func(when string) {
		t.Helper()
		settings, err := store.ScopeSettings(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if want := (control.SettingsEditor{ID: editor.ID, Email: editor.Email}); settings.UpdatedBy == nil || *settings.UpdatedBy != want {
			t.Fatalf("expected the recorded editor %+v %s, got %+v", want, when, settings.UpdatedBy)
		}
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE users SET email = 'moved-' || email WHERE id = $1`, editor.ID); err != nil {
		t.Fatal(err)
	}
	requireEditor("after the user's email changed")
	if _, err := store.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, editor.ID); err != nil {
		t.Fatalf("delete the editor: %v", err)
	}
	requireEditor("after the user was deleted")
}

// A settings write must not wait for the row of the user who writes it: user
// updates lock that row and then wait for applications, and a write holding
// an application would otherwise close the cycle.
func TestPostgresSettingsWriteDoesNotWaitForTheEditorsUserRow(t *testing.T) {
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	store, adminID := openSeededStore(t)
	ctx := t.Context()
	editor, err := store.CreateUser(ctx, adminID, control.User{Email: control.NewID("lock") + "@example.com", Name: "Locked", Roles: []control.Role{control.RoleAdmin}}, "editor-password")
	if err != nil {
		t.Fatal(err)
	}
	app, err := store.CreateApplication(ctx, adminID, control.Application{Name: "Lock " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	writer := openPinnedStore(t, dsn)

	userUpdate, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = userUpdate.Rollback() })
	var holder int
	if err := userUpdate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM users WHERE id = $1 FOR UPDATE`, editor.ID).Scan(&holder); err != nil {
		t.Fatal(err)
	}

	mode := "enforce"
	done := make(chan error, 1)
	go func() {
		_, err := writer.UpdateScopeSettings(ctx, editor.ID, control.SettingsScope{ApplicationID: app.ID},
			control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: &mode}})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the settings write is still waiting while a user update holds the editor's row (it waits for %v)", blockers(t, store.db, writer.pid))
	}
	if blocked := blockers(t, store.db, writer.pid); len(blocked) != 0 {
		t.Fatalf("the writer waits for %v", blocked)
	}
}
