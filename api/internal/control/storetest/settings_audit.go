package storetest

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// settingsAuditRows is the settings.update rows of one application, by id.
func settingsAuditRows(t *testing.T, store control.Store, appID string) map[string]control.AuditLog {
	t.Helper()
	logs, err := store.ListAuditLogs(t.Context())
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	rows := map[string]control.AuditLog{}
	for _, log := range logs {
		if log.Action == "settings.update" && log.Resource == appID {
			rows[log.ID] = log
		}
	}
	return rows
}

// SettingsWritesAreAudited checks the audit trail of settings writes: each
// successful write adds exactly one row that names who wrote, the application,
// the environment (empty at the application), and the settings set and
// cleared; a write that is stale, invalid or changes nothing adds none. A row
// read back cannot be used to change the one the store keeps. Details are
// compared as JSON, which is how an audit log is shown and the one form the
// stores share (one holds lists as []string, the other as []any).
func SettingsWritesAreAudited(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Audited " + control.NewID("aud")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "staging", Kind: "staging"})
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
		want := map[string]any{"environment_id": wantEnvironment, "set": wantSet, "clear": wantClear}
		if row.ActorID != actorID || row.Resource != app.ID || asJSON(row.Details) != asJSON(want) {
			t.Fatalf("%s: expected the row {actor %s, resource %s, details %s}, got {actor %s, resource %s, details %s}",
				step, actorID, app.ID, asJSON(want), row.ActorID, row.Resource, asJSON(row.Details))
		}
	}
	requireNoRow := func(step string) {
		t.Helper()
		if rows := newRows(); len(rows) != 0 {
			t.Fatalf("%s: expected no audit row, got %+v", step, rows)
		}
	}

	if _, err := store.UpdateScopeSettings(ctx, actorID, appScope, control.SettingsPatch{
		ExpectedRevision: "0", Hardening: &control.HardeningFields{Mode: text("enforce"), OutsideRequest: text("log")},
		Allowlist: &control.AllowlistFields{Entries: &[]string{"/a"}},
	}); err != nil {
		t.Fatalf("write the application: %v", err)
	}
	requireRow("application write", "", []string{"hardening.mode", "hardening.outside_request", "allowlist.entries"}, []string{})

	if _, err := store.UpdateScopeSettings(ctx, actorID, envScope, control.SettingsPatch{
		ExpectedRevision: "1.0", Allowlist: &control.AllowlistFields{Enabled: flag(true)}, Clear: []string{"hardening.outside_request"},
	}); err != nil {
		t.Fatalf("write the environment: %v", err)
	}
	requireRow("environment write", env.ID, []string{"allowlist.enabled"}, []string{"hardening.outside_request"})

	if _, err := store.UpdateScopeSettings(ctx, actorID, envScope, control.SettingsPatch{
		ExpectedRevision: "1.1", Clear: []string{"allowlist.enabled", "decision_model"},
	}); err != nil {
		t.Fatalf("clear at the environment: %v", err)
	}
	requireRow("environment clear", env.ID, []string{}, []string{"allowlist.enabled", "decision_model"})

	// Writes that do not take effect leave no trace.
	var conflict control.ConflictError
	if _, err := store.UpdateScopeSettings(ctx, actorID, envScope, control.SettingsPatch{ExpectedRevision: "1.1", Hardening: &control.HardeningFields{Mode: text("monitor")}}); !errors.As(err, &conflict) {
		t.Fatalf("expected a stale revision, got %v", err)
	}
	requireNoRow("stale write")
	var invalid control.ValidationError
	if _, err := store.UpdateScopeSettings(ctx, actorID, envScope, control.SettingsPatch{ExpectedRevision: "1.2", Hardening: &control.HardeningFields{Mode: text("paranoid")}}); !errors.As(err, &invalid) {
		t.Fatalf("expected an invalid write, got %v", err)
	}
	requireNoRow("invalid write")
	if _, err := store.UpdateScopeSettings(ctx, actorID, appScope, control.SettingsPatch{ExpectedRevision: "1", Hardening: &control.HardeningFields{Mode: text("enforce")}}); !errors.As(err, &invalid) {
		t.Fatalf("expected a write that changes nothing to be invalid, got %v", err)
	}
	requireNoRow("write that changes nothing")

	// What a caller gets back is its own.
	logs, err := store.ListAuditLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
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
