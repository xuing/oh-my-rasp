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
	scope, editor := storetest.SettingsEditorIsRecorded(t, store, admin)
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
