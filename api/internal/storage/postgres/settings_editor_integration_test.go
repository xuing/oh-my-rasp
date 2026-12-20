package postgres

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// What a settings write recorded is history: changing a user's email or
// deleting the user must not change who is shown as the editor.
func TestPostgresSettingsKeepTheEditorOfAChangedOrDeletedUser(t *testing.T) {
	store, admin := openScratchStore(t)
	scope, editor := storetest.SettingsEditorIsRecorded(t, store, admin)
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
	store, admin := openScratchStore(t)
	ctx := t.Context()
	editor, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: control.NewID("lock") + "@example.com", Name: "Locked", Password: "editor-password", Roles: []control.Role{control.RoleAdmin}, Access: storetest.AllApplications})
	if err != nil {
		t.Fatal(err)
	}
	editorActor := storetest.SignIn(t, store, editor.Email, "editor-password")
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Lock " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	writer, writerPID := pinnedStore(t, store, time.Now)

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
		_, err := writer.UpdateScopeSettings(editorActor.In(ctx), control.SettingsScope{ApplicationID: app.ID},
			control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: &mode}})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the settings write is still waiting while a user update holds the editor's row (it waits for %v)", blockers(t, store.db, writerPID))
	}
	if blocked := blockers(t, store.db, writerPID); len(blocked) != 0 {
		t.Fatalf("the writer waits for %v", blocked)
	}
}
