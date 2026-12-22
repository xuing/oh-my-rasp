package httpapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

const (
	appSettingsPath = "/api/v1/applications/app_default/settings"
	envSettingsPath = "/api/v1/applications/app_default/environments/env_default/settings"
)

func settingsDecisionModel(endpoint string) map[string]any {
	return map[string]any{
		"enabled": true, "provider": "generic_http", "endpoint": endpoint, "model": "small", "block_threshold": 0.9,
		"log_threshold": 0.4, "timeout_ms": 800, "fail_mode": "closed", "trigger_mode": "both", "require_suspicious": false,
		"enabled_hooks": []string{"ssrf", "sql"}, "uri_allowlist": []string{"/api/*"}, "uri_excludelist": []string{},
	}
}

func TestSettingsOperationsReportLayersAndFeedTheAgentPolicy(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "checkout-1")
	pull := func() map[string]any {
		t.Helper()
		policy := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", defaultAppHeaders(), nil)
		return objectValue(t, policy, "config")
	}

	fresh := client.request(t, http.MethodGet, envSettingsPath, token, nil)
	if fresh["revision"] != "0.0" || fresh["environment_id"] != "env_default" || fresh["updated_by"] != nil || fresh["updated_at"] != nil {
		t.Fatalf("expected untouched settings at revision 0.0, got %v", fresh)
	}
	model := objectValue(t, fresh, "decision_model")
	if model["configured"] != false || model["source"] != "default" || len(arrayValue(t, model, "allowed_hooks")) != 11 {
		t.Fatalf("expected an unconfigured decision model, got %v", model)
	}
	if value := objectValue(t, model, "value"); value["provider"] != "jev" || value["enabled"] != false || value["timeout_ms"] != float64(1500) {
		t.Fatalf("an unconfigured decision model still carries the server defaults to start from, got %v", value)
	}
	if _, present := pull()["decision_model"]; present {
		t.Fatal("an unconfigured decision model must not reach the agents")
	}

	app := client.request(t, http.MethodPatch, appSettingsPath, token, map[string]any{
		"expected_revision": "0",
		"hardening":         map[string]any{"mode": "enforce", "outside_request": "log"},
		"decision_model":    settingsDecisionModel("https://scorer.example.com/v1/score"),
	})
	if app["revision"] != "1" || app["environment_id"] != nil || stringValue(t, objectValue(t, app, "updated_by"), "id") != testAdminID || app["updated_at"] == nil {
		t.Fatalf("expected the application's settings at revision 1 edited by the admin, got %v", app)
	}

	env := client.request(t, http.MethodPatch, envSettingsPath, token, map[string]any{
		"expected_revision": "1.0",
		"hardening":         map[string]any{"block_process_execution": false},
		"allowlist":         map[string]any{"enabled": true, "entries": []string{"/health"}},
	})
	hardening := objectValue(t, env, "hardening")
	wantHardening := map[string]any{
		"effective": map[string]any{"mode": "enforce", "block_reflection_abuse": true, "block_process_execution": false, "outside_request": "log"},
		"inherited": map[string]any{"mode": "enforce", "block_reflection_abuse": true, "block_process_execution": true, "outside_request": "log"},
		"own":       map[string]any{"block_process_execution": false},
		"sources":   map[string]any{"mode": "application", "block_reflection_abuse": "default", "block_process_execution": "environment", "outside_request": "application"},
	}
	if env["revision"] != "1.1" || !reflect.DeepEqual(hardening, wantHardening) {
		t.Fatalf("expected the layered hardening at revision 1.1, got %v %v", env["revision"], hardening)
	}
	own := arrayValue(t, client.request(t, http.MethodGet, appSettingsPath, token, nil), "environments_with_own")
	wantOwn := []any{map[string]any{"environment_id": "env_default", "fields": []any{"hardening.block_process_execution", "allowlist.enabled", "allowlist.entries"}}}
	if _, present := env["environments_with_own"]; present || !reflect.DeepEqual(own, wantOwn) {
		t.Fatalf("the application's settings, and only those, name the environments that differ, got %v", own)
	}
	model = objectValue(t, env, "decision_model")
	if model["configured"] != true || model["source"] != "application" || objectValue(t, model, "value")["endpoint"] != "https://scorer.example.com/v1/score" {
		t.Fatalf("expected the inherited decision model, got %v", model)
	}
	if strings.Contains(client.raw(t, http.MethodGet, envSettingsPath, token, nil, nil).Body.String(), "api_key") {
		t.Fatal("settings responses never mention API keys")
	}

	config := pull()
	if !reflect.DeepEqual(config["hardening"], wantHardening["effective"]) {
		t.Fatalf("expected the agents to receive the effective hardening, got %v", config["hardening"])
	}
	if !reflect.DeepEqual(config["allowlist"], map[string]any{"enabled": true, "entries": []any{"/health"}}) {
		t.Fatalf("expected the agents to receive the environment's allowlist, got %v", config["allowlist"])
	}
	agentModel := objectValue(t, config, "decision_model")
	if agentModel["endpoint"] != "https://scorer.example.com/v1/score" || agentModel["timeout_ms"] != float64(800) || len(agentModel) != 13 {
		t.Fatalf("expected the agents to receive the 13 decision model members, got %v", agentModel)
	}

	stale := client.raw(t, http.MethodPatch, envSettingsPath, token, nil, map[string]any{"expected_revision": "1.0", "hardening": map[string]any{"mode": "monitor"}})
	assertErrorBody(t, stale, http.StatusConflict, map[string]any{
		"error":   "conflict",
		"message": "These settings changed since they were loaded. Review the current settings and try again.",
		"fields":  []any{map[string]any{"path": "/expected_revision", "code": "conflict", "message": "no longer matches the current state"}},
	})

	cleared := client.request(t, http.MethodPatch, appSettingsPath, token, map[string]any{"expected_revision": "1", "clear": []string{"decision_model", "hardening.outside_request"}})
	if objectValue(t, cleared, "decision_model")["configured"] != false || objectValue(t, objectValue(t, cleared, "hardening"), "own")["outside_request"] != nil {
		t.Fatalf("expected the cleared fields to fall back to the defaults, got %v", cleared)
	}
	if _, present := pull()["decision_model"]; present {
		t.Fatal("a withdrawn decision model must leave the agents")
	}
}

func TestSettingsPatchesAreRefusedWithPointersTheConsoleMaps(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	field := func(path, code, message string) map[string]any {
		return map[string]any{"path": path, "code": code, "message": message}
	}
	// decisionModel is a patch that sets a valid decision model changed by edit.
	decisionModel := func(edit func(model map[string]any)) map[string]any {
		model := settingsDecisionModel("https://scorer.example.com/v1")
		edit(model)
		return map[string]any{"expected_revision": "0", "decision_model": model}
	}
	for _, tc := range []struct {
		name   string
		path   string
		body   map[string]any
		fields []any
	}{
		{"set and clear the same field", appSettingsPath,
			map[string]any{"expected_revision": "0", "hardening": map[string]any{"mode": "enforce"}, "clear": []string{"hardening.mode"}},
			[]any{field("/hardening/mode", "conflict", "is both set and cleared by this request")}},
		{"clear the same setting twice", appSettingsPath,
			map[string]any{"expected_revision": "0", "clear": []string{"allowlist.entries", "allowlist.entries"}},
			[]any{field("/clear", "invalid", "must not repeat an item")}},
		{"decision model without a member", appSettingsPath,
			decisionModel(func(model map[string]any) { delete(model, "provider") }),
			[]any{field("/decision_model/provider", "required", "is required")}},
		{"decision model member of the wrong type", appSettingsPath,
			decisionModel(func(model map[string]any) { model["enabled"] = "yes" }),
			[]any{field("/decision_model/enabled", "invalid_type", "must be true or false")}},
		{"decision model provider that is not offered", appSettingsPath,
			decisionModel(func(model map[string]any) { model["provider"] = "JEV" }),
			[]any{field("/decision_model/provider", "invalid", `must be one of "jev", "openai_decisions", "generic_http", "openai_compatible"`)}},
		{"empty nested object", envSettingsPath,
			map[string]any{"expected_revision": "0.0", "allowlist": map[string]any{}},
			[]any{field("/allowlist", "invalid", "must set at least one field")}},
		{"allowlist entry with a control character", appSettingsPath,
			map[string]any{"expected_revision": "0", "allowlist": map[string]any{"entries": []string{"/ok", "/a\nb"}}},
			[]any{field("/allowlist/entries/1", "invalid_format", "is not in the expected format")}},
		{"decision model endpoint on a private address", appSettingsPath,
			decisionModel(func(model map[string]any) {
				model["endpoint"] = "https://10.0.0.8/score"
				model["enabled_hooks"] = []string{"sql", "base64"}
			}),
			[]any{
				field("/decision_model/endpoint", "invalid_format", "must be a public host, not a loopback, private or link-local one"),
				field("/decision_model/enabled_hooks/1", "not_allowed", "is not a hook the decision model can adjudicate"),
			}},
		{"decision model with an API key", appSettingsPath,
			decisionModel(func(model map[string]any) { model["api_key"] = "sk-live" }),
			[]any{field("/decision_model/api_key", "not_allowed", "must be configured on each host daemon (OHMYRASP_DECISION_MODEL_API_KEY), never here")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := client.raw(t, http.MethodPatch, tc.path, token, nil, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["error"] != "invalid_request" || !reflect.DeepEqual(body["fields"], tc.fields) {
				t.Fatalf("expected fields %v, got %s", tc.fields, rec.Body.String())
			}
		})
	}
	if got := client.request(t, http.MethodGet, appSettingsPath, token, nil); got["revision"] != "0" {
		t.Fatalf("refused patches must not change anything, got revision %v", got["revision"])
	}

	missing := client.raw(t, http.MethodGet, "/api/v1/applications/app_default/environments/env_missing/settings", token, nil, nil)
	assertErrorBody(t, missing, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
}
