package control

import (
	"testing"
	"time"
)

// The memory store has no way to delete a user, so this reaches into its
// users the way a deleted row would be gone: settings keep the editor they
// recorded, as Postgres does without a foreign key.
func TestMemoryStoreSettingsKeepTheEditorOfADeletedUser(t *testing.T) {
	store := NewMemoryStore(time.Now)
	app, err := store.CreateApplication(t.Context(), "usr_admin", Application{Name: "Edited"})
	if err != nil {
		t.Fatal(err)
	}
	scope := SettingsScope{ApplicationID: app.ID}
	mode := HardeningEnforce
	if _, err := store.UpdateScopeSettings(t.Context(), "usr_admin", scope, SettingsPatch{ExpectedRevision: "0", Hardening: &HardeningFields{Mode: &mode}}); err != nil {
		t.Fatal(err)
	}
	email := store.users["usr_admin"].Email
	store.mu.Lock()
	delete(store.users, "usr_admin")
	store.mu.Unlock()

	settings, err := store.ScopeSettings(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	if want := (SettingsEditor{ID: "usr_admin", Email: email}); settings.UpdatedBy == nil || *settings.UpdatedBy != want {
		t.Fatalf("expected the recorded editor %+v, got %+v", want, settings.UpdatedBy)
	}
}
