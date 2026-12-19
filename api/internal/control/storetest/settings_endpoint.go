package storetest

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// SettingsEndpointIsCanonical checks that a decision model's endpoint is kept
// in one spelling whatever the client sent: trimmed, with the scheme in lower
// case and the host as sent. Sending the same model again in a different
// spelling is then a write that changes nothing, refused as one and not
// audited, and a different spelling of another host is a change.
func SettingsEndpointIsCanonical(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Canonical " + control.NewID("can")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	scope := control.SettingsScope{ApplicationID: app.ID}
	model := func(endpoint string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"enabled": true, "provider": "generic_http", "endpoint": endpoint, "model": "small", "block_threshold": 0.9,
			"log_threshold": 0.5, "timeout_ms": 1500, "fail_mode": "open", "trigger_mode": "suspicious_miss",
			"require_suspicious": true, "enabled_hooks": []string{"sql"}, "uri_allowlist": []string{}, "uri_excludelist": []string{},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(revision, endpoint string) (control.ScopeSettings, error) {
		return store.UpdateScopeSettings(ctx, actorID, scope, control.SettingsPatch{ExpectedRevision: revision, DecisionModel: model(endpoint)})
	}
	first, err := write("0", "  HTTPS://Scorer.Example.com/v1/Score ")
	if err != nil {
		t.Fatalf("write the model: %v", err)
	}
	const canonical = "https://Scorer.Example.com/v1/Score"
	stored := func(settings control.ScopeSettings) string {
		t.Helper()
		if settings.Own.DecisionModel == nil || settings.Own.DecisionModel.Endpoint == nil {
			t.Fatalf("no endpoint stored: %+v", settings.Own)
		}
		return *settings.Own.DecisionModel.Endpoint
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
	if config.DecisionModel == nil || config.DecisionModel.Endpoint == nil || *config.DecisionModel.Endpoint != canonical {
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
