package postgres

import (
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// What a settings write recorded is history: changing a user's email or
// deleting the user must not change who is shown as the editor.
func TestPostgresSettingsKeepTheEditorOfAChangedOrDeletedUser(t *testing.T) {
	store, admin := openScratchStore(t)
	scope, editor := settingsEditorIsRecorded(t, store, admin)
	ctx := t.Context()
	requireEditor := func(when string) {
		t.Helper()
		settings, err := store.ScopeSettings(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if want := control.UserActor(editor.ID, editor.Email, editor.Name); settings.UpdatedBy == nil || *settings.UpdatedBy != want {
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

// settingsEditorIsRecorded writes settings as a second user and renames and
// disables that user: the scope keeps showing the id, email and name the
// write recorded. It returns the editor for tests that go further than the
// store interface (deleting the user).
func settingsEditorIsRecorded(t *testing.T, store control.Store, admin storetest.Actor) (scope control.SettingsScope, editor control.User) {
	t.Helper()
	ctx := t.Context()
	suffix := control.NewID("ed")
	editor, err := store.CreateUser(admin.In(ctx), control.NewUser{Email: suffix + "@example.com", Name: "Editor", Password: "editor-password", Roles: []control.Role{control.RoleAdmin}, Access: allApplications})
	if err != nil {
		t.Fatalf("create the editor: %v", err)
	}
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Edited " + suffix})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	scope = control.SettingsScope{ApplicationID: app.ID}
	mode := "enforce"
	if _, err := store.UpdateScopeSettings(storetest.SignIn(t, store, suffix+"@example.com", "editor-password").In(ctx), scope, control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: &mode}}); err != nil {
		t.Fatalf("write settings as the editor: %v", err)
	}
	requireEditor := func(when string) {
		t.Helper()
		settings, err := store.ScopeSettings(ctx, scope)
		if err != nil {
			t.Fatalf("read settings %s: %v", when, err)
		}
		if want := control.UserActor(editor.ID, editor.Email, "Editor"); settings.UpdatedBy == nil || *settings.UpdatedBy != want {
			t.Fatalf("expected the recorded editor %+v %s, got %+v", want, when, settings.UpdatedBy)
		}
	}
	requireEditor("after the write")
	renamed, viewer := "Renamed Editor", []control.Role{control.RoleViewer}
	if _, err := storetest.EditUser(admin.In(ctx), store, editor.ID, control.UserPatch{Name: &renamed, Roles: &viewer}); err != nil {
		t.Fatalf("rename the editor: %v", err)
	}
	requireEditor("after the user was renamed")
	disabled := true
	if _, err := storetest.EditUser(admin.In(ctx), store, editor.ID, control.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatalf("disable the editor: %v", err)
	}
	requireEditor("after the user was disabled")
	return scope, editor
}
