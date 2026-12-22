package postgres

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// TestPostgresStoreLayersScopeSettings walks one application and environment
// through the settings lifecycle: defaults, values set at each scope and
// inherited, a stale revision refused, fields cleared back to the parent or the
// default, the decision model replaced whole and withdrawn, and the agent
// config that follows each step. Results must be copies, scopes outside the
// application are not found, writes are audited, and deleting the application
// leaves nothing readable.
func TestPostgresStoreLayersScopeSettings(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	suffix := control.NewID("set")
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Settings " + suffix})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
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
		settings, err := store.UpdateScopeSettings(admin.In(ctx), scope, patch)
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
		_, err := store.UpdateScopeSettings(admin.In(ctx), scope, patch)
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
	if appView.Revision != "1" || appView.Sources.Mode != control.SourceApplication || appView.UpdatedBy == nil || appView.UpdatedBy.ID != admin.User.ID || appView.UpdatedBy.Email == "" {
		t.Fatalf("expected the application's own mode at revision 1, edited by %s, got %+v", admin.User.ID, appView)
	}
	if appView.Inherited.Hardening != control.DefaultHardening() || appView.EnvironmentsWithOwn == nil || len(appView.EnvironmentsWithOwn) != 0 {
		t.Fatalf("an application inherits the defaults, and none of its environments differs yet: %+v", appView)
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
	if envView.Inherited.Hardening.OutsideRequest != "log" || envView.Inherited.Allowlist.Enabled || envView.EnvironmentsWithOwn != nil {
		t.Fatalf("the environment inherits the application's values, whatever it sets itself, got %+v", envView)
	}
	if got := get(appScope).EnvironmentsWithOwn; len(got) != 1 || got[0].EnvironmentID != env.ID || !slices.Equal(got[0].Fields, envView.Own.Names()) {
		t.Fatalf("the application names the environment that differs and its fields, got %+v", got)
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

	model := func(endpoint string) *control.DecisionModelInput {
		return &control.DecisionModelInput{DecisionModel: control.DecisionModel{
			Enabled: true, Provider: "generic_http", Endpoint: endpoint, Model: "small", BlockThreshold: 0.9,
			LogThreshold: 0.5, TimeoutMs: 900, FailMode: "closed", TriggerMode: "both", RequireSuspicious: false,
			EnabledHooks: []string{"sql"}, URIAllowlist: []string{}, URIExcludelist: []string{"/static/*"},
		}}
	}
	update(appScope, control.SettingsPatch{ExpectedRevision: "3", DecisionModel: model("https://app.example.com/score")})
	if got := config(envScope).DecisionModel; got == nil || got.Endpoint != "https://app.example.com/score" || got.TimeoutMs != 900 {
		t.Fatalf("expected the environment's agents to inherit the application's decision model, got %+v", got)
	}
	update(envScope, control.SettingsPatch{ExpectedRevision: "4.2", DecisionModel: model("https://env.example.com/score")})
	if got := get(envScope); got.Sources.DecisionModel != control.SourceEnvironment || got.Effective.DecisionModel.Endpoint != "https://env.example.com/score" {
		t.Fatalf("expected the environment's decision model to replace the application's, got %+v", got.Effective.DecisionModel)
	}
	update(envScope, control.SettingsPatch{ExpectedRevision: "4.3", Clear: []string{"decision_model"}})
	if got := config(envScope).DecisionModel; got == nil || got.Endpoint != "https://app.example.com/score" {
		t.Fatalf("expected the environment to inherit the application's decision model again, got %+v", got)
	}
	withdrawn := update(appScope, control.SettingsPatch{ExpectedRevision: "4", Clear: []string{"decision_model"}})
	if withdrawn.Revision != "5" || withdrawn.Sources.DecisionModel != control.SourceDefault || config(envScope).DecisionModel != nil {
		t.Fatalf("expected the decision model withdrawn from the agents, got %+v", withdrawn)
	}

	bare, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "bare", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	bareScope := control.SettingsScope{ApplicationID: app.ID, EnvironmentID: bare.ID}
	update(bareScope, control.SettingsPatch{ExpectedRevision: "5.0", Hardening: &control.HardeningFields{Mode: text("monitor")}})
	update(bareScope, control.SettingsPatch{ExpectedRevision: "5.1", Clear: []string{"hardening.mode"}})
	if got := get(appScope).EnvironmentsWithOwn; len(got) != 1 || got[0].EnvironmentID != env.ID {
		t.Fatalf("an environment that cleared all it set does not differ, got %+v", got)
	}

	view := get(envScope)
	(*view.Own.Allowlist.Entries)[0] = "/changed"
	view.Effective.Allowlist.Entries[1] = "/changed"
	if again := get(envScope); !slices.Equal(again.Effective.Allowlist.Entries, []string{"/health", "/metrics*"}) {
		t.Fatalf("changing a result changed the store: %+v", again.Effective.Allowlist)
	}

	other, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Other settings " + suffix})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	otherEnv, err := store.CreateEnvironment(admin.In(ctx), other.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatalf("create second environment: %v", err)
	}
	for _, scope := range []control.SettingsScope{{ApplicationID: app.ID, EnvironmentID: otherEnv.ID}, {ApplicationID: "app_missing"}} {
		if _, err := store.ScopeSettings(ctx, scope); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected %+v not found on read, got %v", scope, err)
		}
		if _, err := store.UpdateScopeSettings(admin.In(ctx), scope, control.SettingsPatch{ExpectedRevision: "0.0", Hardening: &control.HardeningFields{Mode: text("enforce")}}); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected %+v not found on update, got %v", scope, err)
		}
		if _, err := store.ResolveApplicationConfig(ctx, scope.ApplicationID, scope.EnvironmentID); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected %+v not found for the agent config, got %v", scope, err)
		}
	}

	logs := storetest.AuditLogs(t, store, control.AuditFilter{})
	if !slices.ContainsFunc(logs, func(log control.AuditLog) bool {
		return log.Action == "settings.update" && log.Resource == app.ID && log.Details["environment_id"] == env.ID
	}) {
		t.Fatal("expected environment settings writes to be audited against the application")
	}

	if err := store.DeleteApplication(admin.In(ctx), app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	for _, scope := range []control.SettingsScope{appScope, envScope} {
		if _, err := store.ScopeSettings(ctx, scope); !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("expected the deleted application's settings to be gone, got %v", err)
		}
	}
}

// TestPostgresStoreSerializesConcurrentSettingsWrites starts writers that all
// loaded the same revision: exactly one succeeds, the others are refused as
// stale, and the stored settings are the winner's.
func TestPostgresStoreSerializesConcurrentSettingsWrites(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Concurrent settings " + control.NewID("set")})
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
			_, err := store.UpdateScopeSettings(admin.In(ctx), scope, control.SettingsPatch{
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

// settingsAuditRows is the settings.update rows of one application, by id.
func settingsAuditRows(t *testing.T, store control.Store, appID string) map[string]control.AuditLog {
	t.Helper()
	logs := storetest.AuditLogs(t, store, control.AuditFilter{})
	rows := map[string]control.AuditLog{}
	for _, log := range logs {
		if log.Action == "settings.update" && log.Resource == appID {
			rows[log.ID] = log
		}
	}
	return rows
}

// TestPostgresStoreAuditsSettingsWrites checks the audit trail of settings
// writes: each successful write adds exactly one row that names who wrote, the
// application, the environment (empty at the application), and the settings set
// and cleared; a write that is stale, invalid or changes nothing adds none. A
// row read back cannot be used to change the one the store keeps. Details are
// compared as JSON, which is how an audit log is shown and the one form the
// stores share (one holds lists as []string, the other as []any).
func TestPostgresStoreAuditsSettingsWrites(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Audited " + control.NewID("aud")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	appScope := control.SettingsScope{ApplicationID: app.ID}
	envScope := control.SettingsScope{ApplicationID: app.ID, EnvironmentID: env.ID}
	text := func(value string) *string { return &value }
	flag := func(value bool) *bool { return &value }
	asJSON := func(value any) string {
		t.Helper()
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}

	if known := settingsAuditRows(t, store, app.ID); len(known) != 0 {
		t.Fatalf("a new application has settings audit rows: %v", known)
	}
	// known is the details of every row seen, as JSON at the time it was read.
	known := map[string]string{}
	// newRows returns what has been logged since the last call.
	newRows := func() []control.AuditLog {
		t.Helper()
		var added []control.AuditLog
		for id, log := range settingsAuditRows(t, store, app.ID) {
			if _, seen := known[id]; !seen {
				known[id] = asJSON(log.Details)
				added = append(added, log)
			}
		}
		return added
	}
	requireRow := func(step string, wantEnvironment string, wantSet, wantClear []string) {
		t.Helper()
		rows := newRows()
		if len(rows) != 1 {
			t.Fatalf("%s: expected exactly one audit row, got %d: %+v", step, len(rows), rows)
		}
		row := rows[0]
		want := map[string]any{"name": app.Name, "environment_id": wantEnvironment, "set": wantSet, "clear": wantClear}
		if wantEnvironment != "" {
			want["environment_name"] = env.Name
		}
		if row.Actor.ID != admin.User.ID || row.Resource != app.ID || asJSON(row.Details) != asJSON(want) {
			t.Fatalf("%s: expected the row {actor %s, resource %s, details %s}, got {actor %s, resource %s, details %s}",
				step, admin.User.ID, app.ID, asJSON(want), row.Actor.ID, row.Resource, asJSON(row.Details))
		}
	}
	requireNoRow := func(step string) {
		t.Helper()
		if rows := newRows(); len(rows) != 0 {
			t.Fatalf("%s: expected no audit row, got %+v", step, rows)
		}
	}

	if _, err := store.UpdateScopeSettings(admin.In(ctx), appScope, control.SettingsPatch{
		ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: text("enforce"), OutsideRequest: text("log")},
		Allowlist: &control.AllowlistFields{Entries: &[]string{"/a"}},
	}); err != nil {
		t.Fatalf("write the application: %v", err)
	}
	requireRow("application write", "", []string{"hardening.mode", "hardening.outside_request", "allowlist.entries"}, []string{})

	if _, err := store.UpdateScopeSettings(admin.In(ctx), envScope, control.SettingsPatch{
		ExpectedRevision: "1.0", Allowlist: &control.AllowlistFields{Enabled: flag(true)}, Clear: []string{"hardening.outside_request"},
	}); err != nil {
		t.Fatalf("write the environment: %v", err)
	}
	requireRow("environment write", env.ID, []string{"allowlist.enabled"}, []string{"hardening.outside_request"})

	if _, err := store.UpdateScopeSettings(admin.In(ctx), envScope, control.SettingsPatch{
		ExpectedRevision: "1.1", Clear: []string{"allowlist.enabled", "decision_model"},
	}); err != nil {
		t.Fatalf("clear at the environment: %v", err)
	}
	requireRow("environment clear", env.ID, []string{}, []string{"allowlist.enabled", "decision_model"})

	// Writes that do not take effect leave no trace.
	var conflict control.ConflictError
	if _, err := store.UpdateScopeSettings(admin.In(ctx), envScope, control.SettingsPatch{ExpectedRevision: "1.1", Hardening: &control.HardeningFields{Mode: text("monitor")}}); !errors.As(err, &conflict) {
		t.Fatalf("expected a stale revision, got %v", err)
	}
	requireNoRow("stale write")
	var invalid control.ValidationError
	if _, err := store.UpdateScopeSettings(admin.In(ctx), envScope, control.SettingsPatch{ExpectedRevision: "1.2", Hardening: &control.HardeningFields{Mode: text("paranoid")}}); !errors.As(err, &invalid) {
		t.Fatalf("expected an invalid write, got %v", err)
	}
	requireNoRow("invalid write")
	if _, err := store.UpdateScopeSettings(admin.In(ctx), appScope, control.SettingsPatch{ExpectedRevision: "1", Hardening: &control.HardeningFields{Mode: text("enforce")}}); !errors.As(err, &invalid) {
		t.Fatalf("expected a write that changes nothing to be invalid, got %v", err)
	}
	requireNoRow("write that changes nothing")

	// What a caller gets back is its own.
	logs := storetest.AuditLogs(t, store, control.AuditFilter{})
	for _, log := range logs {
		if log.Resource != app.ID || log.Action != "settings.update" {
			continue
		}
		log.Details["environment_id"] = "tampered"
		if set, ok := log.Details["set"].([]string); ok && len(set) > 0 {
			set[0] = "tampered"
		}
		if set, ok := log.Details["set"].([]any); ok && len(set) > 0 {
			set[0] = "tampered"
		}
		log.Details["added"] = true
	}
	after := settingsAuditRows(t, store, app.ID)
	for id, before := range known {
		if got := asJSON(after[id].Details); got != before {
			t.Fatalf("changing a row that was read changed the audit log: %s became %s", before, got)
		}
	}
}

// TestPostgresStoreKeepsOneSpellingOfTheDecisionEndpoint checks that a decision
// model's endpoint is kept in one spelling whatever the client sent: trimmed,
// with the scheme in lower case and the host as sent. Sending the same model
// again in a different spelling is then a write that changes nothing, refused
// as one and not audited, and a different spelling of another host is a change.
func TestPostgresStoreKeepsOneSpellingOfTheDecisionEndpoint(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Canonical " + control.NewID("can")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	scope := control.SettingsScope{ApplicationID: app.ID}
	model := func(endpoint string) *control.DecisionModelInput {
		return &control.DecisionModelInput{DecisionModel: control.DecisionModel{
			Enabled: true, Provider: "generic_http", Endpoint: endpoint, Model: "small", BlockThreshold: 0.9,
			LogThreshold: 0.5, TimeoutMs: 1500, FailMode: "open", TriggerMode: "suspicious_miss",
			RequireSuspicious: true, EnabledHooks: []string{"sql"}, URIAllowlist: []string{}, URIExcludelist: []string{},
		}}
	}
	write := func(revision, endpoint string) (control.ScopeSettings, error) {
		return store.UpdateScopeSettings(admin.In(ctx), scope, control.SettingsPatch{ExpectedRevision: revision, DecisionModel: model(endpoint)})
	}
	first, err := write("0", "  HTTPS://Scorer.Example.com/v1/Score ")
	if err != nil {
		t.Fatalf("write the model: %v", err)
	}
	const canonical = "https://Scorer.Example.com/v1/Score"
	stored := func(settings control.ScopeSettings) string {
		t.Helper()
		if settings.Own.DecisionModel == nil {
			t.Fatalf("no decision model stored: %+v", settings.Own)
		}
		return settings.Own.DecisionModel.Endpoint
	}
	if got := stored(first); got != canonical {
		t.Fatalf("expected the stored endpoint %q, got %q", canonical, got)
	}
	read, err := store.ScopeSettings(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if got := stored(read); got != canonical {
		t.Fatalf("expected the endpoint read back as %q, got %q", canonical, got)
	}
	config, err := store.ResolveApplicationConfig(ctx, app.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if config.DecisionModel == nil || config.DecisionModel.Endpoint != canonical {
		t.Fatalf("expected agents to receive %q, got %+v", canonical, config.DecisionModel)
	}

	rows := len(settingsAuditRows(t, store, app.ID))
	for _, again := range []string{"HTTPS://Scorer.Example.com/v1/Score", canonical, "  https://Scorer.Example.com/v1/Score  ", "Https://Scorer.Example.com/v1/Score"} {
		_, err := write(first.Revision, again)
		var invalid control.ValidationError
		if !errors.As(err, &invalid) || !slices.ContainsFunc(invalid.Fields, func(f control.FieldError) bool { return f.Path == "" && f.Code == control.FieldInvalid }) {
			t.Fatalf("expected sending %q again to change nothing, got %v", again, err)
		}
	}
	if got := len(settingsAuditRows(t, store, app.ID)); got != rows {
		t.Fatalf("writes that change nothing were audited: %d rows became %d", rows, got)
	}
	if read, err = store.ScopeSettings(ctx, scope); err != nil || read.Revision != first.Revision {
		t.Fatalf("expected the revision %q to stay, got %q (%v)", first.Revision, read.Revision, err)
	}

	// Another host is another endpoint, whatever its case.
	changed, err := write(first.Revision, "https://scorer.example.com/v1/Score")
	if err != nil {
		t.Fatalf("write another host: %v", err)
	}
	if got := stored(changed); got != "https://scorer.example.com/v1/Score" {
		t.Fatalf("expected the host's case kept as sent, got %q", got)
	}
}
