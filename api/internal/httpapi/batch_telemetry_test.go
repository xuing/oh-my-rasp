package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEventsBatchIdempotencyPartialRejectAndLimits(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default",
		"hostname":       "batch-agent-1",
		"runtime":        "java",
		"version":        "1.0.0",
	})
	agentID := stringValue(t, agent, "id")

	rule := client.request(t, http.MethodPost, "/api/v1/alert-rules", token, map[string]any{
		"application_id": "app_default",
		"name":           "Batch critical SQLi alert",
		"enabled":        true,
		"event_type":     "attack",
		"severity":       "critical",
		"condition":      "severity == critical",
		"target":         "https://hooks.example.com/batch",
	})
	ruleID := stringValue(t, rule, "id")

	// Batch 1: 2 valid (1 critical attack with client_event_id, 1 medium without) + 2 malformed.
	resp1 := client.raw(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"events": []map[string]any{
			{
				"client_event_id": "evt_idem_1",
				"type":            "attack",
				"hook":            "sql",
				"algorithm":       "sql_regex",
				"severity":        "critical",
				"message":         "SQL injection detected",
			},
			{
				"client_event_id": "evt_bad_type",
				"type":            "bogus",
				"severity":        "high",
				"message":         "bad type",
			},
			{
				"type":     "attack",
				"severity": "medium",
				"message":  "no client id event",
			},
			{
				"client_event_id": "evt_no_msg",
				"type":            "error",
				"severity":        "low",
				"message":         "",
			},
		},
	})
	if resp1.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid batch with partial rejects, got %d: %s", resp1.Code, resp1.Body.String())
	}
	var body1 map[string]any
	if err := json.Unmarshal(resp1.Body.Bytes(), &body1); err != nil {
		t.Fatalf("decode batch 1 response: %v", err)
	}
	if body1["accepted"] != float64(2) || body1["deduplicated"] != float64(0) {
		t.Fatalf("unexpected batch 1 counts: %#v", body1)
	}
	rejected1 := arrayValue(t, body1, "rejected")
	if len(rejected1) != 2 {
		t.Fatalf("expected 2 rejected items, got %#v", rejected1)
	}
	r0 := rejected1[0].(map[string]any)
	r1 := rejected1[1].(map[string]any)
	if r0["index"] != float64(1) || r0["code"] != "invalid_type" || r0["client_event_id"] != "evt_bad_type" {
		t.Fatalf("unexpected rejection[0]: %#v", r0)
	}
	if r1["index"] != float64(3) || r1["code"] != "missing_message" || r1["client_event_id"] != "evt_no_msg" {
		t.Fatalf("unexpected rejection[1]: %#v", r1)
	}

	countDeliveriesForRule := func() int {
		deliveries := client.request(t, http.MethodGet, "/api/v1/alert-deliveries?application_id=app_default", token, nil)
		count := 0
		for _, raw := range arrayValue(t, deliveries, "items") {
			if raw.(map[string]any)["alert_rule_id"] == ruleID {
				count++
			}
		}
		return count
	}
	if got := countDeliveriesForRule(); got != 1 {
		t.Fatalf("expected 1 alert delivery after batch 1, got %d", got)
	}

	// Batch 2 (retry): duplicate evt_idem_1 (twice!) + one fresh low event -> deduplicated=2, accepted=1, 0 new alerts.
	resp2 := client.raw(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"events": []map[string]any{
			{
				"client_event_id": "evt_idem_1",
				"type":            "attack",
				"severity":        "critical",
				"message":         "SQL injection detected",
			},
			{
				"client_event_id": "evt_idem_2",
				"type":            "attack",
				"severity":        "low",
				"message":         "fresh event",
			},
			{
				"client_event_id": "evt_idem_2",
				"type":            "attack",
				"severity":        "low",
				"message":         "in-batch duplicate",
			},
		},
	})
	if resp2.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for retry batch, got %d: %s", resp2.Code, resp2.Body.String())
	}
	var body2 map[string]any
	if err := json.Unmarshal(resp2.Body.Bytes(), &body2); err != nil {
		t.Fatalf("decode batch 2 response: %v", err)
	}
	if body2["accepted"] != float64(1) || body2["deduplicated"] != float64(2) {
		t.Fatalf("expected accepted=1 deduplicated=2 on retry, got %#v", body2)
	}
	if got := countDeliveriesForRule(); got != 1 {
		t.Fatalf("expected retry to fire 0 duplicate alerts (total still 1), got %d", got)
	}

	// Envelope limit: >200 events returns 400.
	tooMany := make([]map[string]any, 201)
	for i := range tooMany {
		tooMany[i] = map[string]any{"type": "attack", "severity": "low", "message": "m"}
	}
	respOverCount := client.raw(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"events":         tooMany,
	})
	if respOverCount.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >200 events, got %d: %s", respOverCount.Code, respOverCount.Body.String())
	}

	// Body size limit: >2 MiB returns 400.
	oversizedJSON := `{"application_id":"app_default","environment_id":"env_default","agent_id":"` + agentID + `","events":[{"type":"attack","severity":"low","message":"` + strings.Repeat("A", (2<<20)+1024) + `"}]}`
	respOverSize := client.rawBody(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), oversizedJSON)
	if respOverSize.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >2 MiB batch body, got %d: %s", respOverSize.Code, respOverSize.Body.String())
	}
}

func TestUnknownAgentReturns404WhileBadSecretReturns401(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	// Create a second app + agent to verify cross-app access stays 401 (no cross-tenant leakage).
	otherApp := client.request(t, http.MethodPost, "/api/v1/applications", token, map[string]any{"name": "Other App"})
	otherAppID := stringValue(t, otherApp, "id")
	otherAppSecret := stringValue(t, otherApp, "secret")
	otherEnv := client.request(t, http.MethodPost, "/api/v1/applications/"+otherAppID+"/environments", token, map[string]any{"name": "prod", "kind": "production"})
	otherEnvID := stringValue(t, otherEnv, "id")
	otherAgent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", appHeaders(otherAppID, otherAppSecret), map[string]any{
		"environment_id": otherEnvID,
		"hostname":       "other-host",
		"runtime":        "java",
		"version":        "1.0.0",
	})
	otherAgentID := stringValue(t, otherAgent, "id")

	badSecretHeaders := appHeaders("app_default", "wrong-secret")

	assertError := func(name string, method string, path string, headers map[string]string, body any, wantCode int, wantErr string) {
		t.Helper()
		resp := client.raw(t, method, path, "", headers, body)
		if resp.Code != wantCode {
			t.Fatalf("%s: expected HTTP %d, got %d: %s", name, wantCode, resp.Code, resp.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s: decode error JSON: %v", name, err)
		}
		if payload["error"] != wantErr {
			t.Fatalf("%s: expected error=%q, got %#v", name, wantErr, payload)
		}
	}

	// Bad app secret always yields 401 even for unknown agent IDs.
	assertError("bad secret heartbeat", http.MethodPost, "/api/v1/agents/agt_missing/heartbeat", badSecretHeaders, map[string]any{"status": "online"}, http.StatusUnauthorized, "unauthorized")
	assertError("bad secret policy", http.MethodGet, "/api/v1/agents/agt_missing/policy", badSecretHeaders, nil, http.StatusUnauthorized, "unauthorized")
	assertError("bad secret batch", http.MethodPost, "/api/v1/events/batch", badSecretHeaders, map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": "agt_missing",
		"events": []map[string]any{{"type": "attack", "severity": "high", "message": "x"}},
	}, http.StatusUnauthorized, "unauthorized")

	// Valid app secret with unknown/deleted agent ID yields 404 agent_not_found.
	assertError("unknown agent heartbeat", http.MethodPost, "/api/v1/agents/agt_deleted/heartbeat", defaultAppHeaders(), map[string]any{"status": "online"}, http.StatusNotFound, "agent_not_found")
	assertError("unknown agent policy", http.MethodGet, "/api/v1/agents/agt_deleted/policy", defaultAppHeaders(), nil, http.StatusNotFound, "agent_not_found")
	assertError("unknown agent single event", http.MethodPost, "/api/v1/events/attack", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": "agt_deleted", "severity": "high", "message": "x",
	}, http.StatusNotFound, "agent_not_found")
	assertError("unknown agent batch", http.MethodPost, "/api/v1/events/batch", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": "agt_deleted",
		"events": []map[string]any{{"type": "attack", "severity": "high", "message": "x"}},
	}, http.StatusNotFound, "agent_not_found")
	assertError("unknown agent telemetry", http.MethodPost, "/api/v1/telemetry/rule-overhead", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": "agt_deleted",
		"samples": []map[string]any{{"rule_id": "sql_regex", "hook": "sql", "executions": 10}},
	}, http.StatusNotFound, "agent_not_found")

	// Cross-app agent ID must stay 401 unauthorized (not 404).
	assertError("cross-app heartbeat", http.MethodPost, "/api/v1/agents/"+otherAgentID+"/heartbeat", defaultAppHeaders(), map[string]any{"status": "online"}, http.StatusUnauthorized, "unauthorized")
}

func TestHeartbeatPersistsRuntimeState(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default",
		"hostname":       "runtime-state-host",
		"runtime":        "java",
		"version":        "2.0.0",
	})
	agentID := stringValue(t, agent, "id")

	hb := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", defaultAppHeaders(), map[string]any{
		"status": "online",
		"runtime_state": map[string]any{
			"mode":                     "block",
			"outside_request":          "log",
			"installed_policy_id":      "pol_default",
			"installed_policy_version": 4,
			"control_write_refused":    true,
			"hook_misses_count":        3,
			"hook_misses_suppressed":   1,
			"agent_line":               "java21",
			"java_version":             "25.0.1",
			"daemon_version":           "0.3.0",
		},
	})
	rs, ok := hb["runtime_state"].(map[string]any)
	if !ok || rs["mode"] != "block" || rs["outside_request"] != "log" || rs["control_write_refused"] != true || rs["hook_misses_count"] != float64(3) {
		t.Fatalf("unexpected heartbeat runtime_state: %#v", hb)
	}

	// Follow-up heartbeat without runtime_state preserves prior runtime_state.
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", defaultAppHeaders(), map[string]any{
		"status": "online",
	})

	agentsResp := client.request(t, http.MethodGet, "/api/v1/agents?application_id=app_default", token, nil)
	items := arrayValue(t, agentsResp, "items")
	if len(items) != 1 {
		t.Fatalf("expected 1 agent, got %#v", items)
	}
	listed := items[0].(map[string]any)
	listedRS, ok := listed["runtime_state"].(map[string]any)
	if !ok || listedRS["agent_line"] != "java21" || listedRS["installed_policy_version"] != float64(4) || listedRS["hook_misses_count"] != float64(3) {
		t.Fatalf("expected persisted runtime_state in GET /agents, got %#v", listed)
	}
}

func TestTelemetryRuleOverheadEndpoint(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default",
		"hostname":       "telemetry-host",
		"runtime":        "java",
		"version":        "2.0.0",
	})
	agentID := stringValue(t, agent, "id")

	resp := client.raw(t, http.MethodPost, "/api/v1/telemetry/rule-overhead", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default",
		"environment_id": "env_default",
		"agent_id":       agentID,
		"samples": []map[string]any{
			{
				"policy_id":      "pol_default",
				"policy_version": 2,
				"rule_id":        "sql_regex",
				"hook":           "sql",
				"executions":     1500,
				"blocked":        4,
				"total_ns":       75_000_000,
				"max_ns":         850_000,
			},
			{
				"rule_id":    "command_userinput",
				"hook":       "command",
				"executions": 200,
				"total_ns":   4_000_000,
				"max_ns":     120_000,
			},
		},
	})
	if resp.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for telemetry/rule-overhead, got %d: %s", resp.Code, resp.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode telemetry response: %v", err)
	}
	if body["accepted"] != float64(2) {
		t.Fatalf("expected accepted=2, got %#v", body)
	}

	// Telemetry bypasses security event outbox completely.
	events := client.request(t, http.MethodGet, "/api/v1/events/performance", token, nil)
	if len(arrayValue(t, events, "items")) != 0 {
		t.Fatalf("expected rule-overhead telemetry to bypass events outbox, got %#v", events)
	}
}

func TestEventsBatchDeduplicationIsScopedPerAgent(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	agentA := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default",
		"hostname":       "agent-a",
		"runtime":        "java",
		"version":        "1.0.0",
	})
	agentB := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default",
		"hostname":       "agent-b",
		"runtime":        "java",
		"version":        "1.0.0",
	})
	agentAID := stringValue(t, agentA, "id")
	agentBID := stringValue(t, agentB, "id")

	rule := client.request(t, http.MethodPost, "/api/v1/alert-rules", token, map[string]any{
		"application_id": "app_default",
		"name":           "Agent-scoped dedup alert",
		"enabled":        true,
		"event_type":     "attack",
		"severity":       "critical",
		"condition":      "severity == critical",
		"target":         "https://hooks.example.com/scoped",
	})
	ruleID := stringValue(t, rule, "id")

	send := func(agentID string) map[string]any {
		t.Helper()
		resp := client.raw(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), map[string]any{
			"application_id": "app_default",
			"environment_id": "env_default",
			"agent_id":       agentID,
			"events": []map[string]any{{
				"client_event_id": "same_client_seq_1",
				"type":            "attack",
				"severity":        "critical",
				"message":         "SQLi from " + agentID,
			}},
		})
		if resp.Code != http.StatusAccepted {
			t.Fatalf("batch for %s: got %d: %s", agentID, resp.Code, resp.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode batch response: %v", err)
		}
		return out
	}

	resA1 := send(agentAID)
	resB1 := send(agentBID)
	resA2 := send(agentAID)

	if resA1["accepted"] != float64(1) || resA1["deduplicated"] != float64(0) {
		t.Fatalf("expected agentA first send accepted=1 deduplicated=0, got %#v", resA1)
	}
	if resB1["accepted"] != float64(1) || resB1["deduplicated"] != float64(0) {
		t.Fatalf("expected agentB reusing same client_event_id NOT to collide: got %#v", resB1)
	}
	if resA2["accepted"] != float64(0) || resA2["deduplicated"] != float64(1) {
		t.Fatalf("expected agentA retry deduplicated=1, got %#v", resA2)
	}

	deliveries := client.request(t, http.MethodGet, "/api/v1/alert-deliveries?application_id=app_default", token, nil)
	matched := 0
	for _, raw := range arrayValue(t, deliveries, "items") {
		if raw.(map[string]any)["alert_rule_id"] == ruleID {
			matched++
		}
	}
	if matched != 2 {
		t.Fatalf("expected 2 independent alert deliveries (1 per distinct agent), got %d", matched)
	}
}

func TestMaxBodyBytesRejectsOversizedTrailingWhitespaceAndGarbage(t *testing.T) {
	client := newTestClient(t)
	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default",
		"hostname":       "body-limit-agent",
		"runtime":        "java",
		"version":        "1.0.0",
	})
	agentID := stringValue(t, agent, "id")

	validBatch := `{"application_id":"app_default","environment_id":"env_default","agent_id":"` + agentID + `","events":[{"type":"attack","severity":"low","message":"ok"}]}`
	validTelemetry := `{"application_id":"app_default","environment_id":"env_default","agent_id":"` + agentID + `","samples":[{"rule_id":"sql_regex","hook":"sql","executions":1}]}`

	sendRaw := func(path string, body string, contentLength int64) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range defaultAppHeaders() {
			req.Header.Set(k, v)
		}
		if contentLength != 0 {
			req.ContentLength = contentLength
		}
		rec := httptest.NewRecorder()
		client.handler.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range []struct {
		name      string
		path      string
		body      string
		cl        int64
		wantError string
	}{
		{
			name:      "batch Content-Length over 2 MiB rejected before decode",
			path:      "/api/v1/events/batch",
			body:      validBatch,
			cl:        (2 << 20) + 1,
			wantError: "batch_too_large",
		},
		{
			name:      "batch chunked valid JSON plus >2 MiB trailing spaces rejected",
			path:      "/api/v1/events/batch",
			body:      validBatch + strings.Repeat(" ", (2<<20)+64),
			cl:        -1,
			wantError: "batch_too_large",
		},
		{
			name:      "batch trailing garbage after valid JSON rejected",
			path:      "/api/v1/events/batch",
			body:      validBatch + ` {"extra":true}`,
			cl:        0,
			wantError: "invalid_json",
		},
		{
			name:      "telemetry chunked valid JSON plus >2 MiB trailing spaces rejected",
			path:      "/api/v1/telemetry/rule-overhead",
			body:      validTelemetry + strings.Repeat(" ", (2<<20)+64),
			cl:        -1,
			wantError: "batch_too_large",
		},
		{
			name:      "telemetry trailing garbage rejected",
			path:      "/api/v1/telemetry/rule-overhead",
			body:      validTelemetry + ` trailing`,
			cl:        0,
			wantError: "invalid_json",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := sendRaw(tc.path, tc.body, tc.cl)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if payload["error"] != tc.wantError {
				t.Fatalf("expected error=%q, got %#v", tc.wantError, payload)
			}
		})
	}
}
