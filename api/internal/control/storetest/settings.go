package storetest

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// ScopeSettingsLayering walks one application and environment through the
// settings lifecycle: defaults, values set at each scope and inherited, a
// stale revision refused, fields cleared back to the parent or the default,
// the decision model replaced whole and withdrawn, and the agent config that
// follows each step. Results must be copies, scopes outside the application
// are not found, writes are audited, and deleting the application leaves
// nothing readable.
func ScopeSettingsLayering(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	suffix := control.NewID("set")
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Settings " + suffix})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	appScope := control.SettingsScope{ApplicationID: app.ID}
	envScope := control.SettingsScope{ApplicationID: app.ID, EnvironmentID: env.ID}
	get := func(scope control.SettingsScope) control.ScopeSettings {
		t.Helper()
		settings, err := store.ScopeSettings(ctx, scope)
		if err != nil {
			t.Fatalf("read settings of %+v: %v", scope, err)
		}
		return settings
	}
	update := func(scope control.SettingsScope, patch control.SettingsPatch) control.ScopeSettings {
		t.Helper()
		settings, err := store.UpdateScopeSettings(ctx, actorID, scope, patch)
		if err != nil {
			t.Fatalf("update settings of %+v with %+v: %v", scope, patch, err)
		}
		if read := get(scope); read.Revision != settings.Revision {
			t.Fatalf("an update returned revision %q, a read %q", settings.Revision, read.Revision)
		}
		return settings
	}
	config := func(scope control.SettingsScope) control.ApplicationConfig {
		t.Helper()
		config, err := store.ResolveApplicationConfig(ctx, scope.ApplicationID, scope.EnvironmentID)
		if err != nil {
			t.Fatalf("resolve config of %+v: %v", scope, err)
		}
		return config
	}
	requireStale := func(scope control.SettingsScope, patch control.SettingsPatch) {
		t.Helper()
		_, err := store.UpdateScopeSettings(ctx, actorID, scope, patch)
		var conflict control.ConflictError
		if !errors.As(err, &conflict) || conflict.Field != "/expected_revision" {
			t.Fatalf("expected revision %q to be stale, got %v", patch.ExpectedRevision, err)
		}
	}
	text := func(value string) *string { return &value }
	flag := func(value bool) *bool { return &value }

	fresh := get(envScope)
	if fresh.Revision != "0.0" || fresh.Effective.Hardening != control.DefaultHardening() || len(fresh.Own.Names()) != 0 ||
		fresh.Sources.Mode != control.SourceDefault || fresh.Sources.DecisionModel != control.SourceDefault || fresh.UpdatedBy != nil {
		t.Fatalf("a new application stores nothing and reads the defaults, got %+v", fresh)
	}
	if config(envScope).DecisionModel != nil {
		t.Fatal("no decision model reaches the agents until a scope configures one")
	}

	appView := update(appScope, control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: text("enforce"), OutsideRequest: text("log")}})
	if appView.Revision != "1" || appView.Sources.Mode != control.SourceApplication || appView.UpdatedBy == nil || appView.UpdatedBy.ID != actorID || appView.UpdatedBy.Email == "" {
		t.Fatalf("expected the application's own mode at revision 1, edited by %s, got %+v", actorID, appView)
	}
	if inherited := get(envScope); inherited.Revision != "1.0" || inherited.Sources.Mode != control.SourceApplication || inherited.Effective.Hardening.Mode != "enforce" {
		t.Fatalf("expected the environment to inherit the application's mode, got %+v", inherited)
	}

	envView := update(envScope, control.SettingsPatch{
		ExpectedRevision: "1.0",
		Hardening:        &control.HardeningFields{OutsideRequest: text("block"), BlockReflectionAbuse: flag(false)},
		Allowlist:        &control.AllowlistFields{Enabled: flag(true), Entries: &[]string{"/health", "/metrics*"}},
	})
	if envView.Revision != "1.1" || envView.Sources.OutsideRequest != control.SourceEnvironment || envView.Sources.Mode != control.SourceApplication ||
		!slices.Equal(envView.Own.Names(), []string{"hardening.block_reflection_abuse", "hardening.outside_request", "allowlist.enabled", "allowlist.entries"}) {
		t.Fatalf("expected the environment's own fields at revision 1.1, got %+v", envView)
	}
	wantEnv := control.ApplicationConfig{
		Hardening: control.Hardening{Mode: "enforce", BlockReflectionAbuse: false, BlockProcessExecution: true, OutsideRequest: "block"},
		Allowlist: control.Allowlist{Enabled: true, Entries: []string{"/health", "/metrics*"}},
	}
	if got := config(envScope); got.Hardening != wantEnv.Hardening || got.Allowlist.Enabled != wantEnv.Allowlist.Enabled || !slices.Equal(got.Allowlist.Entries, wantEnv.Allowlist.Entries) {
		t.Fatalf("expected the environment's agents to receive %+v, got %+v", wantEnv, got)
	}
	if got := config(appScope); got.Hardening.OutsideRequest != "log" || got.Allowlist.Enabled {
		t.Fatalf("the environment's fields must not reach the application's own agents, got %+v", got)
	}

	// The environment's revision covers the application's row: an application
	// change makes an environment form stale too.
	update(appScope, control.SettingsPatch{ExpectedRevision: "1", Hardening: &control.HardeningFields{BlockProcessExecution: flag(false)}})
	requireStale(envScope, control.SettingsPatch{ExpectedRevision: "1.1", Hardening: &control.HardeningFields{Mode: text("monitor")}})
	requireStale(appScope, control.SettingsPatch{ExpectedRevision: "1", Hardening: &control.HardeningFields{Mode: text("monitor")}})

	cleared := update(envScope, control.SettingsPatch{ExpectedRevision: "2.1", Clear: []string{"hardening.outside_request"}})
	if cleared.Revision != "2.2" || cleared.Sources.OutsideRequest != control.SourceApplication || cleared.Effective.Hardening.OutsideRequest != "log" {
		t.Fatalf("expected a cleared environment field to inherit the application's, got %+v", cleared)
	}
	update(appScope, control.SettingsPatch{ExpectedRevision: "2", Clear: []string{"hardening.outside_request"}})
	if back := get(envScope); back.Sources.OutsideRequest != control.SourceDefault || back.Effective.Hardening.OutsideRequest != "block" {
		t.Fatalf("expected a field cleared at both scopes to take the default, got %+v", back)
	}

	model := func(endpoint string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{
			"enabled": true, "provider": "generic_http", "endpoint": endpoint, "model": "small", "block_threshold": 0.9,
			"log_threshold": 0.5, "timeout_ms": 900, "fail_mode": "closed", "trigger_mode": "both", "require_suspicious": false,
			"enabled_hooks": []string{"sql"}, "uri_allowlist": []string{}, "uri_excludelist": []string{"/static/*"},
		})
		return raw
	}
	update(appScope, control.SettingsPatch{ExpectedRevision: "3", DecisionModel: model("https://app.example.com/score")})
	if got := config(envScope).DecisionModel; got == nil || got.Endpoint == nil || *got.Endpoint != "https://app.example.com/score" || got.TimeoutMs == nil || *got.TimeoutMs != 900 {
		t.Fatalf("expected the environment's agents to inherit the application's decision model, got %+v", got)
	}
	update(envScope, control.SettingsPatch{ExpectedRevision: "4.2", DecisionModel: model("https://env.example.com/score")})
	if got := get(envScope); got.Sources.DecisionModel != control.SourceEnvironment || got.Effective.DecisionModel.Endpoint != "https://env.example.com/score" {
		t.Fatalf("expected the environment's decision model to replace the application's, got %+v", got.Effective.DecisionModel)
	}
	update(envScope, control.SettingsPatch{ExpectedRevision: "4.3", Clear: []string{"decision_model"}})
	if got := config(envScope).DecisionModel; got == nil || got.Endpoint == nil || *got.Endpoint != "https://app.example.com/score" {
		t.Fatalf("expected the environment to inherit the application's decision model again, got %+v", got)
	}
	withdrawn := update(appScope, control.SettingsPatch{ExpectedRevision: "4", Clear: []string{"decision_model"}})
	if withdrawn.Revision != "5" || withdrawn.Sources.DecisionModel != control.SourceDefault || config(envScope).DecisionModel != nil {
		t.Fatalf("expected the decision model withdrawn from the agents, got %+v", withdrawn)
	}

	view := get(envScope)
	(*view.Own.Allowlist.Entries)[0] = "/changed"
	view.Effective.Allowlist.Entries[1] = "/changed"
	if again := get(envScope); !slices.Equal(again.Effective.Allowlist.Entries, []string{"/health", "/metrics*"}) {
		t.Fatalf("changing a result changed the store: %+v", again.Effective.Allowlist)
	}

	other, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Other settings " + suffix})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	otherEnv, err := store.CreateEnvironment(ctx, actorID, other.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatalf("create second environment: %v", err)
	}
	for _, scope := range []control.SettingsScope{{ApplicationID: app.ID, EnvironmentID: otherEnv.ID}, {ApplicationID: "app_missing"}} {
		if _, err := store.ScopeSettings(ctx, scope); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected %+v not found on read, got %v", scope, err)
		}
		if _, err := store.UpdateScopeSettings(ctx, actorID, scope, control.SettingsPatch{ExpectedRevision: "0.0", Hardening: &control.HardeningFields{Mode: text("enforce")}}); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected %+v not found on update, got %v", scope, err)
		}
		if _, err := store.ResolveApplicationConfig(ctx, scope.ApplicationID, scope.EnvironmentID); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected %+v not found for the agent config, got %v", scope, err)
		}
	}

	logs, err := store.ListAuditLogs(ctx)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	if !slices.ContainsFunc(logs, func(log control.AuditLog) bool {
		return log.Action == "settings.update" && log.Resource == app.ID && log.Details["environment_id"] == env.ID
	}) {
		t.Fatal("expected environment settings writes to be audited against the application")
	}

	if err := store.DeleteApplication(ctx, actorID, app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	for _, scope := range []control.SettingsScope{appScope, envScope} {
		if _, err := store.ScopeSettings(ctx, scope); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected the deleted application's settings to be gone, got %v", err)
		}
	}
}

// ConcurrentSettingsWrites starts writers that all loaded the same revision:
// exactly one succeeds, the others are refused as stale, and the stored
// settings are the winner's.
func ConcurrentSettingsWrites(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Concurrent settings " + control.NewID("set")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	scope := control.SettingsScope{ApplicationID: app.ID}
	const writers = 8
	type result struct {
		entry string
		err   error
	}
	results := make(chan result, writers)
	start := make(chan struct{})
	for i := range writers {
		go func() {
			entry := "/writer/" + strconv.Itoa(i)
			<-start
			_, err := store.UpdateScopeSettings(ctx, actorID, scope, control.SettingsPatch{
				ExpectedRevision: "0", Allowlist: &control.AllowlistFields{Entries: &[]string{entry}},
			})
			results <- result{entry, err}
		}()
	}
	close(start)
	var winners []string
	for range writers {
		r := <-results
		var conflict control.ConflictError
		switch {
		case r.err == nil:
			winners = append(winners, r.entry)
		case errors.As(r.err, &conflict) && conflict.Field == "/expected_revision":
		default:
			t.Fatalf("expected success or a stale revision, got %v", r.err)
		}
	}
	if len(winners) != 1 {
		t.Fatalf("expected exactly one writer to succeed, got %v", winners)
	}
	settings, err := store.ScopeSettings(ctx, scope)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if settings.Revision != "1" || !slices.Equal(settings.Effective.Allowlist.Entries, winners) {
		t.Fatalf("expected the winner's entries at revision 1, got %q %v", settings.Revision, settings.Effective.Allowlist.Entries)
	}
}

// SettingsEditorIsRecorded writes settings as a second user and renames and
// disables that user: the scope keeps showing the id and email the write
// recorded. It returns the editor's id and email for tests that go further
// than the store interface (deleting the user).
func SettingsEditorIsRecorded(t *testing.T, store control.Store, actorID string) (scope control.SettingsScope, editor control.User) {
	t.Helper()
	ctx := t.Context()
	suffix := control.NewID("ed")
	editor, err := store.CreateUser(ctx, actorID, control.User{Email: suffix + "@example.com", Name: "Editor", Roles: []control.Role{control.RoleAdmin}}, "editor-password")
	if err != nil {
		t.Fatalf("create the editor: %v", err)
	}
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Edited " + suffix})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	scope = control.SettingsScope{ApplicationID: app.ID}
	mode := "enforce"
	if _, err := store.UpdateScopeSettings(ctx, editor.ID, scope, control.SettingsPatch{ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: &mode}}); err != nil {
		t.Fatalf("write settings as the editor: %v", err)
	}
	requireEditor := func(when string) {
		t.Helper()
		settings, err := store.ScopeSettings(ctx, scope)
		if err != nil {
			t.Fatalf("read settings %s: %v", when, err)
		}
		if want := (control.SettingsEditor{ID: editor.ID, Email: editor.Email}); settings.UpdatedBy == nil || *settings.UpdatedBy != want {
			t.Fatalf("expected the recorded editor %+v %s, got %+v", want, when, settings.UpdatedBy)
		}
	}
	requireEditor("after the write")
	if _, err := store.UpdateUser(ctx, actorID, editor.ID, control.User{Name: "Renamed Editor", Roles: []control.Role{control.RoleViewer}}); err != nil {
		t.Fatalf("rename the editor: %v", err)
	}
	requireEditor("after the user was renamed")
	disabled := time.Now()
	if _, err := store.UpdateUser(ctx, actorID, editor.ID, control.User{Name: "Renamed Editor", Roles: []control.Role{control.RoleViewer}, DisabledAt: &disabled}); err != nil {
		t.Fatalf("disable the editor: %v", err)
	}
	requireEditor("after the user was disabled")
	return scope, editor
}
