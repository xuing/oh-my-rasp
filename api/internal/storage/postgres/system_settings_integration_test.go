package postgres

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func set(value string) control.SettingChange { return control.SettingChange{Set: &value} }

var unset = control.SettingChange{Clear: true}

// systemSettingsNow reads the settings as a change of them is prepared: at
// their revision.
func systemSettingsNow(t *testing.T, store control.Store) control.SystemSettings {
	t.Helper()
	settings, err := store.GetSystemSettings(t.Context())
	if err != nil {
		t.Fatalf("read system settings: %v", err)
	}
	return settings
}

// TestPostgresStoreSystemSettingsChangeOnlyWhatTheyName checks that a change
// touches the members it names and no other, that clearing is explicit, that a
// change which alters nothing is not recorded and advances no revision, that
// every change which does is audited with what it changed and advances the
// revision by one, and that a change prepared against an earlier revision is
// refused with the settings as they are. store must hold no system setting yet.
func TestPostgresStoreSystemSettingsChangeOnlyWhatTheyName(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	read := func() control.SystemSettings {
		t.Helper()
		settings, err := store.GetSystemSettings(ctx)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return settings
	}
	if got := read(); got.PublicURL != "" || got.AgentMinimumVersion != "" || got.UpdatedBy != nil || !got.UpdatedAt.IsZero() || got.Revision != 1 {
		t.Fatalf("expected nothing set, got %+v", got)
	}
	update := func(change control.SystemSettingsChange) control.SystemSettings {
		t.Helper()
		change.ExpectedRevision = read().Revision
		settings, err := store.UpdateSystemSettings(admin.In(ctx), change)
		if err != nil {
			t.Fatalf("update %+v: %v", change, err)
		}
		if read().PublicURL != settings.PublicURL || read().AgentMinimumVersion != settings.AgentMinimumVersion {
			t.Fatalf("expected the update to answer what a read then says, got %+v and %+v", settings, read())
		}
		return settings
	}

	got := update(control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/api")})
	if got.PublicURL != "https://rasp.example.test/api" || got.AgentMinimumVersion != "" || got.Revision != 2 {
		t.Fatalf("expected the URL only, got %+v", got)
	}
	if by := got.UpdatedBy; by == nil || by.Kind != control.ActorUser || by.ID != admin.User.ID || by.Email == "" || got.UpdatedAt.IsZero() {
		t.Fatalf("expected the change recorded under the administrator, got %+v", got)
	}
	got = update(control.SystemSettingsChange{AgentMinimumVersion: set("2.0.0-rc.1+build.5")})
	if got.PublicURL != "https://rasp.example.test/api" || got.AgentMinimumVersion != "2.0.0-rc.1+build.5" || got.Revision != 3 {
		t.Fatalf("expected the second change to leave the URL, got %+v", got)
	}
	stamp := got.UpdatedAt
	var stale control.ConflictError
	if _, err := store.UpdateSystemSettings(admin.In(ctx), control.SystemSettingsChange{ExpectedRevision: 2, PublicURL: unset}); !errors.As(err, &stale) ||
		stale.Field != "/expected_revision" || stale.Current.(control.SystemSettings).Revision != 3 {
		t.Fatalf("expected a change prepared at revision 1 to be refused with the settings at revision 2, got %v", err)
	}

	// A change that alters nothing writes nothing: no new time, no entry.
	entries := func() []control.AuditLog {
		t.Helper()
		page, err := store.ListAuditLogs(ctx, control.AuditFilter{Action: "system_settings.update", Resource: "system-settings"}, nil, control.MaxAuditPageSize)
		if err != nil {
			t.Fatal(err)
		}
		return page.Items
	}
	before := len(entries())
	for _, change := range []control.SystemSettingsChange{
		{},
		{PublicURL: set("https://rasp.example.test/api")},
		{AgentMinimumVersion: set("2.0.0-rc.1+build.5"), PublicURL: set("https://rasp.example.test/api")},
	} {
		if got := update(change); !got.UpdatedAt.Equal(stamp) || got.Revision != 3 {
			t.Fatalf("expected %+v to change nothing, got %+v", change, got)
		}
	}
	if len(entries()) != before {
		t.Fatal("expected no audit entry for a change that altered nothing")
	}

	got = update(control.SystemSettingsChange{PublicURL: unset})
	if got.PublicURL != "" || got.AgentMinimumVersion != "2.0.0-rc.1+build.5" {
		t.Fatalf("expected clearing the URL to leave the version, got %+v", got)
	}
	got = update(control.SystemSettingsChange{PublicURL: set("http://localhost:8080"), AgentMinimumVersion: unset})
	if got.PublicURL != "http://localhost:8080" || got.AgentMinimumVersion != "" {
		t.Fatalf("expected one change to set one member and clear the other, got %+v", got)
	}
	time.Sleep(3 * time.Millisecond) // entries recorded in one microsecond list in no set order
	update(control.SystemSettingsChange{PublicURL: unset})
	if got := read(); got.PublicURL != "" || got.AgentMinimumVersion != "" || got.UpdatedBy == nil {
		t.Fatalf("expected both unset by someone, got %+v", got)
	}

	// The newest entry says what the last change did.
	logged := entries()
	if len(logged) != before+3 {
		t.Fatalf("expected an entry per change that altered something, got %d after %d", len(logged), before)
	}
	last := logged[0]
	url, _ := last.Details["public_url"].(map[string]any)
	if last.Actor.ID != admin.User.ID || url["from"] != "http://localhost:8080" || url["to"] != nil || len(last.Details) != 1 {
		t.Fatalf("expected the entry to say the URL went from the old value to unset, got %+v", last)
	}
}

// TestPostgresStoreSystemSettingsRefuseInvalidValues checks that a change with
// any invalid member is refused as a whole, naming each invalid member's
// pointer and reason, and that settings which pass are stored exactly as given.
func TestPostgresStoreSystemSettingsRefuseInvalidValues(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	type problem struct{ path, code string }
	long := strings.Repeat("a", 2049)
	for name, tc := range map[string]struct {
		change control.SystemSettingsChange
		want   []problem
	}{
		"not http":          {control.SystemSettingsChange{PublicURL: set("ftp://rasp.example.test")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"no scheme":         {control.SystemSettingsChange{PublicURL: set("rasp.example.test")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"empty":             {control.SystemSettingsChange{PublicURL: set("")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"no host":           {control.SystemSettingsChange{PublicURL: set("https:///path")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"user info":         {control.SystemSettingsChange{PublicURL: set("https://user:secret@rasp.example.test")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"query":             {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/?token=1")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"fragment":          {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/#top")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"empty fragment":    {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/#")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"space":             {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/a b")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"port out of range": {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test:99999")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"non-ASCII host":    {control.SystemSettingsChange{PublicURL: set("https://münchen.example.test")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"non-ASCII path":    {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/é")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"bad escape":        {control.SystemSettingsChange{PublicURL: set("https://rasp.example.test/a%2")}, []problem{{"/public_url", control.FieldInvalidFormat}}},
		"too long":          {control.SystemSettingsChange{PublicURL: set("https://" + long)}, []problem{{"/public_url", control.FieldTooLong}}},
		"short version":     {control.SystemSettingsChange{AgentMinimumVersion: set("1.2")}, []problem{{"/agent_minimum_version", control.FieldInvalidFormat}}},
		"v prefix":          {control.SystemSettingsChange{AgentMinimumVersion: set("v1.2.3")}, []problem{{"/agent_minimum_version", control.FieldInvalidFormat}}},
		"leading zero":      {control.SystemSettingsChange{AgentMinimumVersion: set("01.2.3")}, []problem{{"/agent_minimum_version", control.FieldInvalidFormat}}},
		"empty pre-release": {control.SystemSettingsChange{AgentMinimumVersion: set("1.2.3-")}, []problem{{"/agent_minimum_version", control.FieldInvalidFormat}}},
		"empty version":     {control.SystemSettingsChange{AgentMinimumVersion: set("")}, []problem{{"/agent_minimum_version", control.FieldInvalidFormat}}},
		"long version":      {control.SystemSettingsChange{AgentMinimumVersion: set("1.2.3-" + strings.Repeat("a", 40))}, []problem{{"/agent_minimum_version", control.FieldTooLong}}},
		"set and cleared":   {control.SystemSettingsChange{PublicURL: control.SettingChange{Set: ptr("https://rasp.example.test"), Clear: true}}, []problem{{"/public_url", control.FieldNotAllowed}}},
		"both members": {control.SystemSettingsChange{PublicURL: set("nope"), AgentMinimumVersion: set("1.2")},
			[]problem{{"/public_url", control.FieldInvalidFormat}, {"/agent_minimum_version", control.FieldInvalidFormat}}},
		"a valid member beside an invalid one": {control.SystemSettingsChange{PublicURL: set("https://fine.example.test"), AgentMinimumVersion: set("x")},
			[]problem{{"/agent_minimum_version", control.FieldInvalidFormat}}},
	} {
		tc.change.ExpectedRevision = systemSettingsNow(t, store).Revision
		_, err := store.UpdateSystemSettings(admin.In(ctx), tc.change)
		var invalid control.ValidationError
		if !errors.As(err, &invalid) || !errors.Is(err, control.ErrInvalid) {
			t.Errorf("%s: expected a validation error, got %v", name, err)
			continue
		}
		var got []problem
		for _, field := range invalid.Fields {
			got = append(got, problem{field.Path, field.Code})
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
	if got, err := store.GetSystemSettings(ctx); err != nil || got.PublicURL != "" || got.AgentMinimumVersion != "" || got.UpdatedBy != nil {
		t.Fatalf("expected refused changes to leave nothing set, got %+v (%v)", got, err)
	}
	for _, url := range []string{"https://rasp.example.test", "http://10.0.0.1:8080/base/path", "https://[::1]:8443", "HTTPS://Rasp.Example.test:443/x", "https://rasp.example.test/caf%C3%A9", "http://xn--mnchen-3ya.example.test"} {
		got, err := store.UpdateSystemSettings(admin.In(ctx), control.SystemSettingsChange{ExpectedRevision: systemSettingsNow(t, store).Revision, PublicURL: set(url)})
		if err != nil || got.PublicURL != url {
			t.Errorf("expected %q to be stored as given, got %q (%v)", url, got.PublicURL, err)
		}
	}
	for _, version := range []string{"0.0.0", "1.4.0", "10.20.30", "1.0.0-alpha.1", "2.0.0-rc.1+build.5", "1.0.0+20130313144700"} {
		got, err := store.UpdateSystemSettings(admin.In(ctx), control.SystemSettingsChange{ExpectedRevision: systemSettingsNow(t, store).Revision, AgentMinimumVersion: set(version)})
		if err != nil || got.AgentMinimumVersion != version {
			t.Errorf("expected %q to be stored as given, got %q (%v)", version, got.AgentMinimumVersion, err)
		}
	}
}

func ptr[T any](value T) *T { return &value }

// TestPostgresStoreSystemSettingsRecordWhoChangedThem checks that the settings
// name the user who last changed them as they were then, which neither a rename
// nor the user's deletion changes. deleteUser removes the user from the store.
func TestPostgresStoreSystemSettingsRecordWhoChangedThem(t *testing.T) {
	store, admin := openScratchStore(t)
	deleteUser := deleteUserRow(store)
	ctx := t.Context()
	engineer, err := store.CreateUser(admin.In(ctx), control.NewUser{Name: "Ada", Email: control.NewID("ada") + "@example.test", Password: "settings-password-1", Roles: []control.Role{control.RoleAdmin}, Access: allApplications})
	if err != nil {
		t.Fatal(err)
	}
	change := control.SystemSettingsChange{ExpectedRevision: systemSettingsNow(t, store).Revision, PublicURL: set("https://ada.example.test")}
	if _, err := store.UpdateSystemSettings(storetest.SignIn(t, store, engineer.Email, "settings-password-1").In(ctx), change); err != nil {
		t.Fatal(err)
	}
	want := control.RecordedActor{Kind: control.ActorUser, ID: engineer.ID, Email: engineer.Email, Name: "Ada"}
	if _, err := storetest.EditUser(admin.In(ctx), store, engineer.ID, control.UserPatch{Name: new("Grace")}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	deleteUser(t, engineer.ID)
	got, err := store.GetSystemSettings(ctx)
	if err != nil || got.UpdatedBy == nil || *got.UpdatedBy != want {
		t.Fatalf("expected the change recorded as %+v after the user was renamed and deleted, got %+v (%v)", want, got.UpdatedBy, err)
	}
}

// TestPostgresStoreSystemSettingsNameOneActorPerChange checks that a change
// names its actor once: the answer, a later read and the audit entry say the
// same.
func TestPostgresStoreSystemSettingsNameOneActorPerChange(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	ada, err := store.CreateUser(admin.In(ctx), control.NewUser{Name: "Ada", Email: control.NewID("ada") + "@example.test", Password: "settings-password-1", Roles: []control.Role{control.RoleAdmin}, Access: allApplications})
	if err != nil {
		t.Fatal(err)
	}
	change := control.SystemSettingsChange{ExpectedRevision: systemSettingsNow(t, store).Revision, PublicURL: set("https://ada.example.test")}
	answered, err := store.UpdateSystemSettings(storetest.SignIn(t, store, ada.Email, "settings-password-1").In(ctx), change)
	if err != nil {
		t.Fatal(err)
	}
	read := systemSettingsNow(t, store)
	page, err := store.ListAuditLogs(ctx, control.AuditFilter{Action: "system_settings.update", Resource: "system-settings"}, nil, 1)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected the change's audit entry, got %v (%v)", page.Items, err)
	}
	want := control.RecordedActor{Kind: control.ActorUser, ID: ada.ID, Email: ada.Email, Name: "Ada"}
	for who, got := range map[string]*control.RecordedActor{"the answer": answered.UpdatedBy, "a read": read.UpdatedBy, "the audit entry": &page.Items[0].Actor} {
		if got == nil || *got != want {
			t.Errorf("expected %s to name %+v, got %+v", who, want, got)
		}
	}
}
