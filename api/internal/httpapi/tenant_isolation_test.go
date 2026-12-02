package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestApplicationEntitlementsApplyToListsLookupsAndWholeBatches(t *testing.T) {
	const a = "app_default"
	const root = "/api/v1"
	store := testMemoryStore(time.Now)
	c := newTestClientWithServer(t, NewServer(store, slog.Default()))
	admin := c.login(t)
	app, err := store.CreateApplication(t.Context(), "admin", control.Application{Name: "Private reports"})
	if err != nil {
		t.Fatal(err)
	}
	b := app.ID
	environment, err := store.CreateEnvironment(t.Context(), "admin", b, control.Environment{Name: "Private"})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := store.RegisterAgent(t.Context(), b, app.Secret, control.Agent{EnvironmentID: environment.ID})
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]string{}
	for _, id := range []string{a, b} {
		event, err := store.IngestEvent(t.Context(), control.SecurityEvent{ApplicationID: id, Type: "attack", Hook: "sql"})
		if err != nil {
			t.Fatal(err)
		}
		events[id] = event.ID
		_, err = store.IngestDependency(t.Context(), control.Dependency{ApplicationID: id, Name: "reports", Version: "1", Ecosystem: "maven"})
		if err != nil {
			t.Fatal(err)
		}
	}
	other := c.request(t, "POST", root+"/policies", admin, map[string]any{"application_id": b, "name": "Private policy"})
	shared := c.request(t, "POST", root+"/policies", admin, map[string]any{"name": "Shared reports"})
	user := c.request(t, "POST", root+"/users", admin, map[string]any{"email": "scoped@example.test", "password": "scoped-example", "name": "Reports", "roles": []string{"security_engineer"}, "allowed_application_ids": []string{a}})
	login := c.request(t, "POST", root+"/auth/login", "", map[string]any{"email": "scoped@example.test", "password": "scoped-example"})
	token := stringValue(t, objectValue(t, login, "session"), "token")
	// An organization scrape cannot populate a cached response for a scoped operator.
	if r := c.raw(t, "GET", "/metrics", admin, nil, nil); r.Code != 200 || !strings.Contains(r.Body.String(), app.ID) {
		t.Fatalf("global scrape %d", r.Code)
	}
	if r := c.raw(t, "GET", "/metrics", token, nil, nil); r.Code != 200 || strings.Contains(r.Body.String(), app.ID) {
		t.Fatalf("scoped scrape %d: %s", r.Code, r.Body.String())
	}
	if r := c.raw(t, "GET", "/metrics", "", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous scrape: %d", r.Code)
	}
	allowed := c.request(t, "POST", root+"/policies", token, map[string]any{"application_id": a, "name": "Scoped reports"})
	policyPath := root + "/policies/" + stringValue(t, allowed, "id")
	rules := map[string]any{"rules": []any{map[string]string{"name": "Reports", "hook": "sql", "expression": "arg contains report", "action": "log", "type": "declarative"}}}
	c.request(t, "POST", policyPath+"/versions", token, rules)
	c.request(t, "POST", policyPath+"/rollout", token, map[string]any{"version": 1, "canary_percent": 100, "application_id": a})
	for _, path := range []string{"/applications", "/applications/export", "/agents", "/events/attack", "/dependencies", "/dependencies/export", "/policies"} {
		res := c.request(t, "GET", root+path, token, nil)
		bytes, _ := json.Marshal(res)
		if strings.Contains(string(bytes), b) || strings.Contains(string(bytes), events[b]) {
			t.Fatalf("%s leaked outside scope: %s", path, bytes)
		}
	}
	overview := c.request(t, "GET", root+"/analytics/overview", token, nil)
	if overview["event_count"] != float64(1) || overview["application_count"] != float64(1) {
		t.Fatalf("overview %+v", overview)
	}
	deps := c.request(t, "GET", root+"/dependencies/summary", token, nil)
	if deps["dependency_count"] != float64(1) {
		t.Fatalf("summary %+v", deps)
	}
	c.request(t, "POST", root+"/events/"+events[a]+"/export-case", token, map[string]string{"kind": "benign"})
	mixed := map[string]any{"ids": []string{events[a], events[b]}}
	for _, attempt := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/events/attack?application_id=" + b, nil},
		{"POST", "/events/" + events[b] + "/export-case", map[string]string{"kind": "benign"}},
		{"POST", "/events/recycle-bin/delete", mixed}, {"POST", "/events/recycle-bin/restore", mixed}, {"POST", "/events/recycle-bin/purge", mixed},
		{"DELETE", "/agents/" + agent.ID, nil}, {"POST", "/agents/batch-delete", map[string]any{"ids": []string{agent.ID}}},
		{"PUT", "/applications/" + b + "/settings", map[string]any{"key": "test", "value": map[string]any{}}},
		{"POST", "/policies/" + stringValue(t, other, "id") + "/versions", rules},
		{"POST", "/policies/" + stringValue(t, shared, "id") + "/versions", rules},
		{"POST", "/policies/" + stringValue(t, shared, "id") + "/rollback", map[string]any{}},
		{"POST", "/policies/" + stringValue(t, allowed, "id") + "/rollout", map[string]any{"version": 1, "canary_percent": 100, "application_id": b}},
		{"POST", "/policies", map[string]string{"name": "Global policy"}},
	} {
		r := c.raw(t, attempt.method, root+attempt.path, token, nil, attempt.body)
		if r.Code != http.StatusForbidden && r.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", attempt.method, attempt.path, r.Code, r.Body.String())
		}
	}
	active, err := store.ListEvents(t.Context(), control.SecurityEventQuery{})
	if err != nil || len(active) != 2 {
		t.Fatalf("denied batch changed events: %v %v", active, err)
	}
	audits, err := store.ListAuditLogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	denied := 0
	for _, entry := range audits {
		if entry.ActorID == user["id"] && entry.Action == "access.denied" {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("missing denial audit")
	}
	userPath := root + "/users/" + stringValue(t, user, "id")
	c.request(t, "PUT", userPath, admin, map[string]any{"name": "Reports", "roles": []string{"security_engineer"}, "disabled": false, "allowed_application_ids": []string{b}})
	res := c.request(t, "GET", root+"/events/attack", token, nil)
	bytes, _ := json.Marshal(res)
	if !strings.Contains(string(bytes), events[b]) || strings.Contains(string(bytes), events[a]) {
		t.Fatalf("stale grants: %s", bytes)
	}
	all := c.request(t, "GET", root+"/applications", admin, nil)
	if len(all["items"].([]any)) != 2 {
		t.Fatalf("admin scope: %v", all)
	}
}
