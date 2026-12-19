package control

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestValidateDecisionModelSettingDefaultsAndBounds(t *testing.T) {
	val := DefaultDecisionModelSettingValue()
	if err := ValidateApplicationSettingValue(SettingKeyDecisionModel, val); err != nil {
		t.Fatalf("default decision_model setting must be valid: %v", err)
	}
	if val["enabled"] != false {
		t.Fatalf("decision_model must default to disabled, got %#v", val["enabled"])
	}
	if val["block_threshold"] != DefaultBlockThreshold || val["log_threshold"] != DefaultLogThreshold {
		t.Fatalf("unexpected default thresholds: %#v", val)
	}

	// Wildcard hook expands to all 11 semantic hooks (excluding binary base64).
	expanded := map[string]any{
		"enabled":       true,
		"provider":      "jev",
		"enabled_hooks": []any{"*"},
	}
	if err := ValidateApplicationSettingValue(SettingKeyDecisionModel, expanded); err != nil {
		t.Fatalf("wildcard hook must validate: %v", err)
	}
	hooks, ok := expanded["enabled_hooks"].([]string)
	if !ok || len(hooks) != len(SemanticDecisionHooks) {
		t.Fatalf("expected %d expanded hooks, got %#v", len(SemanticDecisionHooks), expanded["enabled_hooks"])
	}

	invalidCases := []struct {
		name string
		val  map[string]any
	}{
		{"unknown provider", map[string]any{"provider": "unknown"}},
		{"bad endpoint scheme", map[string]any{"provider": "jev", "endpoint": "ftp://example.invalid"}},
		{"plaintext http cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "http://scorer.example/eval"}},
		{"embedded userinfo cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://user:pass@scorer.example/eval"}},
		{"empty userinfo cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://@scorer.example/eval"}},
		{"hostless cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://:443/eval"}},
		{"query credentials cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://scorer.example/eval?api_key=secret123"}},
		{"fragment cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://scorer.example/eval#frag"}},
		{"dot-local cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://scorer.local/eval"}},
		{"cgnat ip cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://100.64.0.10/eval"}},
		{"cloud api_key rejected", map[string]any{"provider": "jev", "api_key": "tsai_secret_12345"}},
		{"loopback cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://127.0.0.1/eval"}},
		{"metadata cloud endpoint", map[string]any{"provider": "generic_http", "endpoint": "https://169.254.169.254/latest"}},
		{"missing endpoint when generic enabled", map[string]any{"enabled": true, "provider": "generic_http", "endpoint": ""}},
		{"log > block", map[string]any{"block_threshold": 0.6, "log_threshold": 0.8}},
		{"block rounds to zero", map[string]any{"block_threshold": 0.00001, "log_threshold": 0.0}},
		{"block out of range", map[string]any{"block_threshold": 1.2}},
		{"timeout too small", map[string]any{"timeout_ms": 10}},
		{"bad fail_mode", map[string]any{"fail_mode": "panic"}},
		{"bad trigger_mode", map[string]any{"trigger_mode": "always_crash"}},
		{"unsupported base64 hook", map[string]any{"enabled_hooks": []any{"base64"}}},
		{"pattern exceeds 256 bytes", map[string]any{"uri_allowlist": []any{"/" + strings.Repeat("a", 260)}}},
		{"pattern contains control char", map[string]any{"uri_excludelist": []any{"/api/\x00bad"}}},
	}
	for _, tc := range invalidCases {
		if err := ValidateApplicationSettingValue(SettingKeyDecisionModel, tc.val); err == nil {
			t.Fatalf("expected validation error for %s, got nil", tc.name)
		}
	}
}

func TestDecisionModelHostLocalCredentialsStripsUnknownFieldsAndBracketsIPv6(t *testing.T) {
	if got := normalizedOrigin("https://[2001:db8::1]:8443/v1"); got != "https://[2001:db8::1]:8443" {
		t.Fatalf("expected bracketed IPv6 origin, got %q", got)
	}
	if got := normalizedOrigin("https://[2001:db8::1]/v1"); got != "https://[2001:db8::1]:443" {
		t.Fatalf("expected default-port bracketed IPv6 origin, got %q", got)
	}
	if got := normalizedOrigin("https://user:pass@api.typesafe.ai/v1"); got != "" {
		t.Fatalf("expected empty origin for userinfo URL, got %q", got)
	}
	for _, trailing := range []string{"https://api.example.com/v1#", "https://api.example.com/v1?"} {
		if err := ValidateApplicationSettingValue(SettingKeyDecisionModel, map[string]any{
			"enabled":  true,
			"provider": "generic_http",
			"endpoint": trailing,
		}); err == nil {
			t.Fatalf("expected trailing query/fragment URL %q to be rejected", trailing)
		}
	}

	// Unconfigured app MUST NOT emit decision_model in ApplicationConfig (preserves host startup scorer).
	emptyCfg := ApplicationConfigFromSettings(map[string]ApplicationSetting{})
	if emptyCfg.DecisionModel != nil {
		t.Fatalf("unsaved decision_model must be omitted from ApplicationConfig, got %#v", emptyCfg.DecisionModel)
	}

	// Legacy stored key + userinfo + query + fragment in MaskDecisionModelSetting are always stripped,
	// and malformed/non-https endpoints are dropped cleanly.
	masked := MaskDecisionModelSetting(map[string]any{
		"enabled":  true,
		"provider": "jev",
		"endpoint": "https://user:pass@api.typesafe.ai/v1/systemone?api_key=leak#frag",
		"api_key":  "legacy_secret",
	})
	if _, hasRaw := masked["api_key"]; hasRaw {
		t.Fatalf("masked setting must never expose raw api_key: %#v", masked)
	}
	if masked["api_key_configured"] != false {
		t.Fatalf("masked cloud setting must report api_key_configured=false: %#v", masked)
	}
	if masked["endpoint"] != "https://api.typesafe.ai/v1/systemone" {
		t.Fatalf("masked setting must strip URL userinfo, query, and fragment, got %#v", masked["endpoint"])
	}
	malformedMasked := MaskDecisionModelSetting(map[string]any{
		"endpoint": "http://127.0.0.1:8080/score?token=bad",
	})
	if malformedMasked["endpoint"] != "" {
		t.Fatalf("masked setting must drop non-https legacy endpoint, got %#v", malformedMasked["endpoint"])
	}

	// Upsert strips unknown/daemon-local keys (such as cache_ttl_secs, cache_max_entries),
	// system settings rejects application-scoped keys, and DeleteApplicationSetting withdraws overrides.
	store := NewMemoryStore(time.Now)
	ctx := context.Background()
	if _, err := store.UpsertSystemSetting(ctx, "usr_admin", SystemSetting{
		Key:   SettingKeyDecisionModel,
		Value: map[string]any{"api_key": "must_reject"},
	}); err == nil {
		t.Fatalf("UpsertSystemSetting must reject application-scoped key %q", SettingKeyDecisionModel)
	}
	saved, err := store.UpsertApplicationSetting(ctx, "usr_admin", ApplicationSetting{
		ApplicationID: "app_default",
		Key:           SettingKeyDecisionModel,
		Value: map[string]any{
			"enabled":           true,
			"provider":          "jev",
			"model":             "jev-latest",
			"block_threshold":   0.90,
			"log_threshold":     0.55,
			"enabled_hooks":     []any{"sql", "command"},
			"cache_ttl_secs":    999999999,
			"cache_max_entries": 999999999,
		},
	})
	if err != nil {
		t.Fatalf("upsert valid non-secret setting: %v", err)
	}
	if _, hasTTL := saved.Value["cache_ttl_secs"]; hasTTL {
		t.Fatalf("unknown/daemon-local cache_ttl_secs must be stripped, got %#v", saved.Value)
	}
	if _, hasMax := saved.Value["cache_max_entries"]; hasMax {
		t.Fatalf("unknown/daemon-local cache_max_entries must be stripped, got %#v", saved.Value)
	}
	if err := store.DeleteApplicationSetting(ctx, "usr_admin", "app_default", "", SettingKeyDecisionModel); err != nil {
		t.Fatalf("delete application decision_model setting: %v", err)
	}
	afterDeleteCfg, err := store.ResolveApplicationConfig(ctx, "app_default", "")
	if err != nil {
		t.Fatalf("resolve config after delete: %v", err)
	}
	if afterDeleteCfg.DecisionModel != nil {
		t.Fatalf("deleted decision_model override must be omitted from ApplicationConfig, got %#v", afterDeleteCfg.DecisionModel)
	}
}
