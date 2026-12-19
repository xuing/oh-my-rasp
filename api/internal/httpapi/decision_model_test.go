package httpapi

import (
	"errors"
	"net/http"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestDecisionModelSettingFlowsIntoAgentPolicyWithoutSecrets(t *testing.T) {
	client := newTestClient(t)
	ctx := t.Context()
	app, envID := client.createApplication(t, "Semantic App")
	appAuth := appHeaders(app.ID, app.Secret)
	save := func(environmentID string, value map[string]any) (control.ApplicationSetting, error) {
		return client.store.UpsertApplicationSetting(ctx, testAdminID, control.ApplicationSetting{
			ApplicationID: app.ID, EnvironmentID: environmentID, Key: "protection.decision_model", Value: value,
		})
	}
	decisionModel := func(agentID string) (map[string]any, bool) {
		t.Helper()
		pulled := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
		config := objectValue(t, pulled, "config")
		if _, present := config["decision_model"]; !present {
			return nil, false
		}
		return objectValue(t, config, "decision_model"), true
	}

	// Register an agent BEFORE saving any decision_model setting -> config.decision_model MUST be omitted.
	agentID := client.registerAgent(t, appAuth, envID, "semantic-node-1")
	if dm, present := decisionModel(agentID); present {
		t.Fatalf("unsaved decision_model must be omitted from GetAgentPolicy to avoid overwriting host startup config: %#v", dm)
	}

	// An upstream api_key is refused (keys stay host-daemon-local).
	if _, err := save("", map[string]any{"enabled": true, "provider": "jev", "api_key": "tsai_live_token_secret"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("expected an upstream api_key to be refused, got %v", err)
	}
	// An endpoint with query credentials is refused.
	if _, err := save("", map[string]any{"enabled": true, "provider": "generic_http", "endpoint": "https://scorer.example/eval?api_key=leak"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("expected an endpoint with query credentials to be refused, got %v", err)
	}

	// Non-secret cloud policy settings flow into GetAgentPolicy without secrets.
	if _, err := save("", map[string]any{
		"enabled":         true,
		"provider":        "jev",
		"endpoint":        "https://api.typesafe.ai/v1/systemone",
		"model":           "jev-latest",
		"block_threshold": 0.88,
		"log_threshold":   0.52,
		"enabled_hooks":   []string{"sql", "command", "request"},
		"uri_allowlist":   []string{"/api/admin/*"},
		"uri_excludelist": []string{"/healthz"},
	}); err != nil {
		t.Fatal(err)
	}
	dm, _ := decisionModel(agentID)
	if dm["enabled"] != true || dm["provider"] != "jev" || dm["block_threshold"] != 0.88 || dm["api_key_configured"] != false {
		t.Fatalf("expected agent policy config.decision_model populated, got %#v", dm)
	}
	if _, leaked := dm["api_key"]; leaked {
		t.Fatalf("agent policy pull must NEVER expose raw api_key (prevents app-bootstrap & legacy-daemon leakage): %#v", dm)
	}

	// System settings refuse the application-scoped protection.decision_model (prevents secret bypass).
	if _, err := client.store.UpsertSystemSetting(ctx, testAdminID, control.SystemSetting{Key: "protection.decision_model", Value: map[string]any{"api_key": "secret_bypass"}}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("expected protection.decision_model to be refused as a system setting, got %v", err)
	}

	// An environment override can be saved and then deleted to inherit the application's again.
	if _, err := save(envID, map[string]any{
		"enabled":         true,
		"provider":        "jev",
		"endpoint":        "https://api.typesafe.ai/v1/systemone",
		"block_threshold": 0.92,
		"log_threshold":   0.60,
		"enabled_hooks":   []string{"command"},
	}); err != nil {
		t.Fatal(err)
	}
	if dm, _ := decisionModel(agentID); dm["block_threshold"] != 0.92 {
		t.Fatalf("expected the environment override block_threshold=0.92, got %#v", dm)
	}
	if err := client.store.DeleteApplicationSetting(ctx, testAdminID, app.ID, envID, "protection.decision_model"); err != nil {
		t.Fatal(err)
	}
	if dm, _ := decisionModel(agentID); dm["block_threshold"] != 0.88 {
		t.Fatalf("expected env delete to fall back to app block_threshold=0.88, got %#v", dm)
	}

	// Deleting the application override withdraws the cloud override completely (host-local default).
	if err := client.store.DeleteApplicationSetting(ctx, testAdminID, app.ID, "", "protection.decision_model"); err != nil {
		t.Fatal(err)
	}
	if dm, present := decisionModel(agentID); present {
		t.Fatalf("expected app delete to omit config.decision_model from agent policy, got %#v", dm)
	}
}
