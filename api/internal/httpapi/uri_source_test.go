package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestPolicyDraftPreservesURISourceAndPreviewsOnlyTheSelectedRoute(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	policy := client.request(t, http.MethodPost, "/api/v1/policies", token, map[string]any{"name": "Report routes"})
	rule := map[string]any{
		"id": "hold_report", "name": "Hold report", "hook": "request", "type": "declarative",
		"action": "block", "severity": "high", "expression": "", "uriSource": "container",
		"when": []map[string]string{{"field": "request.uri", "op": "equals", "value": "/reports/review-only"}},
	}
	created := client.request(t, http.MethodPost, "/api/v1/policies/"+stringValue(t, policy, "id")+"/versions",
		token, map[string]any{"rules": []any{rule}})
	encoded, err := json.Marshal(created["versions"])
	if err != nil {
		t.Fatal(err)
	}
	var versions []struct {
		Rules []struct {
			URISource string `json:"uriSource"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(encoded, &versions); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || len(versions[0].Rules) != 1 || versions[0].Rules[0].URISource != "container" {
		t.Fatalf("returned draft lost its route selection: %s", encoded)
	}
	event := map[string]any{"hook": "request", "attributes": map[string]any{
		"detail.container_uri": "/reports/named", "detail.request_uri": "/reports/review-only", "detail.uri_source": "wrapper",
	}}
	preview := func() map[string]any {
		return client.request(t, http.MethodPost, "/api/v1/policies/test", token, map[string]any{"rule": rule, "event": event})
	}
	if got := preview(); got["matched"] != false || got["unobserved"] != nil {
		t.Fatalf("container preview: %#v", got)
	}
	delete(rule, "uriSource")
	if got := preview(); got["matched"] != true {
		t.Fatalf("legacy wrapper preview: %#v", got)
	}
	rule["uriSource"] = "container"
	event["attributes"] = map[string]any{"uri": "/reports/review-only"}
	if got := preview(); got["matched"] != false || got["unobserved"] == nil {
		t.Fatalf("missing native observation: %#v", got)
	}
	rule["uriSource"] = "wrapper"
	event["attributes"] = map[string]any{"path": "/reports/review-only"}
	if got := preview(); got["matched"] != false || got["unobserved"] == nil {
		t.Fatalf("file path was mistaken for the wrapper URI: %#v", got)
	}
	event["attributes"] = map[string]any{"request.uri": "/reports/review-only"}
	if got := preview(); got["matched"] != true {
		t.Fatalf("named wrapper receipt: %#v", got)
	}

}
