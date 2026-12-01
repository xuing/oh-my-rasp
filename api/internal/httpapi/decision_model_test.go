package httpapi

import (
	"net/http"
	"testing"
)

func TestDecisionModelSettingMasksApiKeyInHttpApiAndFlowsIntoAgentPolicy(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	app := client.request(t, http.MethodPost, "/api/v1/applications", token, map[string]any{
		"name":        "Semantic App",
		"description": "Decision model coverage",
	})
	appID := stringValue(t, app, "id")
	appSecret := stringValue(t, app, "secret")
	appAuth := appHeaders(appID, appSecret)

	env := client.request(t, http.MethodPost, "/api/v1/applications/"+appID+"/environments", token, map[string]any{
		"name": "prod",
		"kind": "production",
	})
	envID := stringValue(t, env, "id")

	// Default list exposes protection.decision_model (disabled, api_key_configured=false).
	listResp := client.request(t, http.MethodGet, "/api/v1/applications/"+appID+"/settings", token, nil)
	var foundDefault map[string]any
	for _, raw := range arrayValue(t, listResp, "items") {
		item, ok := raw.(map[string]any)
		if ok && item["key"] == "protection.decision_model" {
			foundDefault = item
			break
		}
	}
	if foundDefault == nil {
		t.Fatalf("expected protection.decision_model in application settings, got %#v", listResp)
	}
	defVal := objectValue(t, foundDefault, "value")
	if defVal["enabled"] != false || defVal["provider"] != "jev" || defVal["block_threshold"] != 0.85 {
		t.Fatalf("unexpected default decision_model setting: %#v", defVal)
	}
	if defVal["api_key_configured"] != false {
		t.Fatalf("expected api_key_configured=false by default, got %#v", defVal)
	}

	// Register an agent BEFORE saving any decision_model setting -> config.decision_model MUST be omitted.
	reg := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", appAuth, map[string]any{
		"environment_id": envID,
		"hostname":       "semantic-node-1",
		"runtime":        "java",
		"version":        "1.0.0",
	})
	agentID := stringValue(t, reg, "id")
	initialPol := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
	initialCfg := objectValue(t, initialPol, "config")
	if _, present := initialCfg["decision_model"]; present {
		t.Fatalf("unsaved decision_model must be omitted from GetAgentPolicy to avoid overwriting host startup config: %#v", initialCfg)
	}

	// Submitting an upstream api_key to cloud settings is rejected (keys stay host-daemon-local).
	rejected := client.rawBody(t, http.MethodPut, "/api/v1/applications/"+appID+"/settings", token, nil, `{"key":"protection.decision_model","value":{"enabled":true,"provider":"jev","api_key":"tsai_live_token_secret"}}`)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when submitting upstream api_key to cloud settings, got %d: %s", rejected.Code, rejected.Body.String())
	}

	// Upsert non-secret cloud policy settings -> flows into GetAgentPolicy without secrets.
	putResp := client.request(t, http.MethodPut, "/api/v1/applications/"+appID+"/settings", token, map[string]any{
		"key": "protection.decision_model",
		"value": map[string]any{
			"enabled":         true,
			"provider":        "jev",
			"endpoint":        "https://api.typesafe.ai/v1/systemone",
			"model":           "jev-latest",
			"block_threshold": 0.88,
			"log_threshold":   0.52,
			"enabled_hooks":   []string{"sql", "command", "request"},
			"uri_allowlist":   []string{"/api/admin/*"},
			"uri_excludelist": []string{"/healthz"},
		},
	})
	putVal := objectValue(t, putResp, "value")
	if _, leaked := putVal["api_key"]; leaked {
		t.Fatalf("PUT response must never echo raw api_key: %#v", putVal)
	}
	if putVal["api_key_configured"] != false || putVal["block_threshold"] != 0.88 {
		t.Fatalf("unexpected PUT decision_model response: %#v", putVal)
	}

	polResp := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
	cfg := objectValue(t, polResp, "config")
	dm := objectValue(t, cfg, "decision_model")
	if dm["enabled"] != true || dm["provider"] != "jev" || dm["block_threshold"] != 0.88 {
		t.Fatalf("expected agent policy config.decision_model populated, got %#v", dm)
	}
	if _, leaked := dm["api_key"]; leaked {
		t.Fatalf("agent policy pull must NEVER expose raw api_key (prevents app-bootstrap & legacy-daemon leakage): %#v", dm)
	}

	// System-settings route must reject application-scoped protection.decision_model (prevents secret bypass).
	sysRejected := client.rawBody(t, http.MethodPut, "/api/v1/system-settings/protection.decision_model", token, nil, `{"value":{"api_key":"secret_bypass"}}`)
	if sysRejected.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when writing protection.decision_model via system-settings, got %d: %s", sysRejected.Code, sysRejected.Body.String())
	}

	// Endpoint with query credentials must be rejected with 400.
	queryRejected := client.rawBody(t, http.MethodPut, "/api/v1/applications/"+appID+"/settings", token, nil, `{"key":"protection.decision_model","value":{"enabled":true,"provider":"generic_http","endpoint":"https://scorer.example/eval?api_key=leak"}}`)
	if queryRejected.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when endpoint carries query credentials, got %d: %s", queryRejected.Code, queryRejected.Body.String())
	}

	// Environment override can be saved and then deleted to inherit application override again.
	client.request(t, http.MethodPut, "/api/v1/applications/"+appID+"/environments/"+envID+"/settings", token, map[string]any{
		"key": "protection.decision_model",
		"value": map[string]any{
			"enabled":         true,
			"provider":        "jev",
			"endpoint":        "https://api.typesafe.ai/v1/systemone",
			"block_threshold": 0.92,
			"log_threshold":   0.60,
			"enabled_hooks":   []string{"command"},
		},
	})
	envDel := client.raw(t, http.MethodDelete, "/api/v1/applications/"+appID+"/environments/"+envID+"/settings/protection.decision_model", token, nil, nil)
	if envDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting environment decision_model override, got %d: %s", envDel.Code, envDel.Body.String())
	}
	polAfterEnvDel := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
	dmAfterEnvDel := objectValue(t, objectValue(t, polAfterEnvDel, "config"), "decision_model")
	if dmAfterEnvDel["block_threshold"] != 0.88 {
		t.Fatalf("expected env delete to fall back to app block_threshold=0.88, got %#v", dmAfterEnvDel)
	}

	// Application override can be deleted to withdraw cloud override completely (host-local default).
	appDel := client.raw(t, http.MethodDelete, "/api/v1/applications/"+appID+"/settings/protection.decision_model", token, nil, nil)
	if appDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting application decision_model override, got %d: %s", appDel.Code, appDel.Body.String())
	}
	polAfterAppDel := client.requestWithHeaders(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", appAuth, nil)
	cfgAfterAppDel := objectValue(t, polAfterAppDel, "config")
	if _, present := cfgAfterAppDel["decision_model"]; present {
		t.Fatalf("expected app delete to omit config.decision_model from agent policy, got %#v", cfgAfterAppDel)
	}
}
