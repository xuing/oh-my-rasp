package httpapi

import (
	"net/http"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// A version keeps the view of the URI its rule reads, a test of the rule
// answers from that view alone, and the version is not assigned while no agent
// confirms that it can read the container's.
func TestPolicyVersionKeepsTheURISourceOfItsRules(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	policyID := client.createPolicy(t, "Report routes", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "message contains x"}})
	rule := map[string]any{
		"name": "Hold report", "hook": "request", "type": "declarative", "action": "block", "uriSource": "container",
		"when": []map[string]string{{"field": "request.uri", "op": "equals", "value": "/reports/review-only"}},
	}
	created := requireStatus(t, "create the version", client.raw(t, http.MethodPost, "/api/v1/policies/"+policyID+"/versions", token, nil,
		map[string]any{"based_on_latest": 1, "rules": []any{rule}}), http.StatusCreated)
	read := client.request(t, http.MethodGet, "/api/v1/policies/"+policyID+"/versions/2", token, nil)
	for label, version := range map[string]map[string]any{"created": created, "read": read} {
		if source := arrayValue(t, version, "rules")[0].(map[string]any)["uriSource"]; source != "container" {
			t.Fatalf("%s: the version lost its rule's URI source: %v", label, source)
		}
	}
	for _, path := range []string{"/api/v1/policy-assignments", "/api/v1/policy-assignments/preview"} {
		body := map[string]any{"scope": map[string]any{"kind": "installation"}, "action": "assign", "policy_id": policyID, "version": 2}
		if path == "/api/v1/policy-assignments" {
			body["expected_revision"] = 0
		}
		expectField(t, fieldErrors(t, client.raw(t, http.MethodPost, path, token, nil, body)), "/version", control.FieldNotAllowed)
	}

	stored := client.seedEvent(t, control.SecurityEvent{Hook: "request", Severity: "high", Message: "held", Attributes: map[string]any{
		"detail.container_uri": "/reports/named", "detail.request_uri": "/reports/review-only", "detail.uri_source": "wrapper"}})
	before := client.seedEvent(t, control.SecurityEvent{Hook: "request", Severity: "high", Message: "held", Attributes: map[string]any{
		"request.uri": "/reports/review-only"}})
	for _, tc := range []struct {
		name, source, event string
		matched             bool
		unobserved          any
	}{
		{"the container's view", "container", stored, false, nil},
		{"the application's view", "wrapper", stored, true, nil},
		{"no view named", "", stored, true, nil},
		{"the container's view of an event without it", "container", before, false, "container URI was not observed"},
		{"the application's view of an event without a source", "wrapper", before, true, nil},
	} {
		delete(rule, "uriSource")
		if tc.source != "" {
			rule["uriSource"] = tc.source
		}
		got := client.request(t, http.MethodPost, "/api/v1/policies/test", token, map[string]any{"rule": rule, "event_id": tc.event})
		checks := arrayValue(t, got, "checks")
		if got["matched"] != tc.matched || got["unobserved"] != tc.unobserved || checks[len(checks)-1].(map[string]any)["unobserved"] != tc.unobserved {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	rule["uriSource"] = "wrapper"
	path := client.request(t, http.MethodPost, "/api/v1/policies/test", token, map[string]any{"rule": rule,
		"event": map[string]any{"type": "attack", "hook": "request", "attributes": map[string]any{"path": "/reports/review-only"}}})
	if path["matched"] != false || path["unobserved"] != "wrapper URI was not observed" {
		t.Errorf("a file path was taken for the URI: %v", path)
	}
}
