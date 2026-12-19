package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// call sends a request as token and decodes the JSON answer, if any.
func (c *testClient) call(t *testing.T, method string, path string, token string, body any) (int, map[string]any) {
	t.Helper()
	rec := c.raw(t, method, path, token, nil, body)
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code, decoded
}

func fieldProblems(t *testing.T, answer map[string]any) map[string]string {
	t.Helper()
	problems := map[string]string{}
	fields, _ := answer["fields"].([]any)
	for _, raw := range fields {
		field := raw.(map[string]any)
		problems[field["path"].(string)] = field["code"].(string)
	}
	return problems
}

func alertRuleBody(overrides map[string]any) map[string]any {
	body := map[string]any{
		"name": "Critical SQL", "enabled": true, "event_type": "attack", "severity": "high",
		"conditions": []any{map[string]any{"field": "hook", "operator": "equals", "value": "sql"}},
		"target":     "https://hooks.example.test/services/T0/B0/secret",
	}
	for key, value := range overrides {
		if value == nil {
			delete(body, key)
		} else {
			body[key] = value
		}
	}
	return body
}

func (c *testClient) ingestAttack(t *testing.T, hook string, severity string) {
	t.Helper()
	if _, err := c.store.IngestEvent(t.Context(), control.SecurityEvent{Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", AgentID: "agt_a", Hook: hook, Severity: severity, Message: "probe"}); err != nil {
		t.Fatal(err)
	}
}

func TestAlertRuleLifecycleThroughTheAPI(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	status, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{
		"application_id": "app_default", "description": "SQL probes",
		"conditions": []any{
			map[string]any{"field": "hook", "operator": "equals", "value": "sql"},
			map[string]any{"field": "severity", "operator": "at_least", "value": "high"},
		},
	}))
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, created)
	}
	id := stringValue(t, created, "id")
	if created["application_id"] != "app_default" || created["description"] != "SQL probes" || created["severity"] != "high" || created["enabled"] != true {
		t.Fatalf("create answer: %v", created)
	}
	wantConditions := []any{
		map[string]any{"field": "hook", "operator": "equals", "value": "sql"},
		map[string]any{"field": "severity", "operator": "at_least", "value": "high"},
	}
	if fmt.Sprint(created["conditions"]) != fmt.Sprint(wantConditions) || created["condition_error"] != nil || created["target_error"] != nil || created["last_delivery"] != nil {
		t.Fatalf("conditions must read back as submitted, with no error members: %v", created)
	}
	stored, err := client.store.GetAlertRule(t.Context(), id)
	if err != nil || stored.Condition != `v2:hook equals "sql" && severity at_least "high"` {
		t.Fatalf("the stored format stays the condition text: %q %v", stored.Condition, err)
	}

	client.ingestAttack(t, "sql", "critical")
	client.ingestAttack(t, "command", "critical")
	status, fetched := client.call(t, http.MethodGet, "/api/v1/alert-rules/"+id, token, nil)
	last := objectValue(t, fetched, "last_delivery")
	if status != http.StatusOK || last["status"] != "queued" || last["at"] == nil {
		t.Fatalf("get: %d %v", status, fetched)
	}

	status, patched := client.call(t, http.MethodPatch, "/api/v1/alert-rules/"+id, token, map[string]any{"name": "Renamed", "conditions": []any{}})
	if status != http.StatusOK || patched["name"] != "Renamed" || fmt.Sprint(patched["conditions"]) != "[]" || patched["target"] != created["target"] || patched["severity"] != "high" {
		t.Fatalf("patch: %d %v", status, patched)
	}

	status, listed := client.call(t, http.MethodGet, "/api/v1/alert-rules?application_id=app_default", token, nil)
	items := arrayValue(t, listed, "items")
	if status != http.StatusOK || len(items) != 1 || items[0].(map[string]any)["id"] != id {
		t.Fatalf("list: %d %v", status, listed)
	}

	if status, _ := client.call(t, http.MethodDelete, "/api/v1/alert-rules/"+id, token, nil); status != http.StatusNoContent {
		t.Fatalf("delete: %d", status)
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		if status, _ := client.call(t, method, "/api/v1/alert-rules/"+id, token, nil); status != http.StatusNotFound {
			t.Fatalf("%s after delete: %d", method, status)
		}
	}
	if status, _ := client.call(t, http.MethodPatch, "/api/v1/alert-rules/"+id, token, map[string]any{"name": "again"}); status != http.StatusNotFound {
		t.Fatalf("patch after delete: %d", status)
	}
	_, listed = client.call(t, http.MethodGet, "/api/v1/alert-rules", token, nil)
	if got := arrayValue(t, listed, "items"); len(got) != 0 {
		t.Fatalf("a deleted rule is not listed: %v", got)
	}
	_, deliveries := client.call(t, http.MethodGet, "/api/v1/alert-deliveries?rule_id="+id, token, nil)
	if got := arrayValue(t, deliveries, "items"); len(got) != 1 || got[0].(map[string]any)["alert_rule_name"] != "Critical SQL" || got[0].(map[string]any)["status"] != "cancelled" {
		t.Fatalf("history stays, cancelled by the delete: %v", deliveries)
	}
	for _, action := range []string{"alert_rule.create", "alert_rule.update", "alert_rule.delete"} {
		if !client.hasAuditAction(t, action) {
			t.Errorf("expected an %s audit entry", action)
		}
	}
}

func TestEveryEventTypeTheContractAllowsIsAccepted(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	for _, eventType := range []string{"attack", "hook", "performance", "crash", "error", "dependency"} {
		status, answer := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{"name": "On " + eventType, "event_type": eventType, "severity": "low", "conditions": []any{}}))
		if status != http.StatusCreated || answer["event_type"] != eventType || answer["severity"] != "low" {
			t.Errorf("%s: %d %v", eventType, status, answer)
		}
	}
}

func TestAlertRuleInputIsRefusedWithFieldErrors(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	condition := func(field, operator, value string) []any {
		return []any{map[string]any{"field": field, "operator": operator, "value": value}}
	}
	for name, tc := range map[string]struct {
		overrides map[string]any
		want      map[string]string
	}{
		"missing name":            {map[string]any{"name": ""}, map[string]string{"/name": "required"}},
		"long name":               {map[string]any{"name": strings.Repeat("n", 121)}, map[string]string{"/name": "too_long"}},
		"long description":        {map[string]any{"description": strings.Repeat("d", 501)}, map[string]string{"/description": "too_long"}},
		"missing conditions":      {map[string]any{"conditions": nil}, map[string]string{"/conditions": "required"}},
		"missing severity":        {map[string]any{"severity": ""}, map[string]string{"/severity": "required"}},
		"unknown event type":      {map[string]any{"event_type": "audit"}, map[string]string{"/event_type": "invalid_format"}},
		"severity info":           {map[string]any{"severity": "info"}, map[string]string{"/severity": "invalid_format"}},
		"ftp target":              {map[string]any{"target": "ftp://hooks.example.test/a"}, map[string]string{"/target": "invalid_format"}},
		"target without a scheme": {map[string]any{"target": "security-operations"}, map[string]string{"/target": "invalid_format"}},
		"target with credentials": {map[string]any{"target": "https://user:pass@hooks.example.test/a"}, map[string]string{"/target": "invalid_format"}},
		"long target":             {map[string]any{"target": "https://hooks.example.test/" + strings.Repeat("a", 2048)}, map[string]string{"/target": "too_long"}},
		"unknown application":     {map[string]any{"application_id": "app_missing"}, map[string]string{"/application_id": "not_found"}},
		"bad operator":            {map[string]any{"conditions": condition("hook", "==", "sql")}, map[string]string{"/conditions/0/operator": "invalid_format"}},
		"conjunction in value":    {map[string]any{"conditions": condition("hook", "equals", "a && b")}, map[string]string{"/conditions/0/value": "invalid_format"}},
		"bad regular expression":  {map[string]any{"conditions": condition("hook", "matches", "(sql")}, map[string]string{"/conditions/0/value": "invalid_format"}},
		"at_least on a hook":      {map[string]any{"conditions": condition("hook", "at_least", "high")}, map[string]string{"/conditions/0/operator": "not_allowed"}},
		"several at once":         {map[string]any{"name": "", "target": "ops", "conditions": condition("colour", "equals", "red")}, map[string]string{"/name": "required", "/target": "invalid_format", "/conditions/0/field": "invalid_format"}},
	} {
		status, answer := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(tc.overrides))
		got := fieldProblems(t, answer)
		if status != http.StatusBadRequest || answer["error"] != "invalid_request" || fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: expected 400 %v, got %d %v", name, tc.want, status, answer)
		}
	}
	if rules, _ := client.store.ListAlertRules(t.Context()); len(rules) != 0 {
		t.Fatalf("a refused request must store nothing: %v", rules)
	}

	_, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(nil))
	path := "/api/v1/alert-rules/" + stringValue(t, created, "id")
	for name, tc := range map[string]struct {
		body map[string]any
		want map[string]string
	}{
		"empty patch":    {map[string]any{}, map[string]string{"": "required"}},
		"bad target":     {map[string]any{"target": "ops"}, map[string]string{"/target": "invalid_format"}},
		"bad condition":  {map[string]any{"conditions": condition("hook", "matches", "(")}, map[string]string{"/conditions/0/value": "invalid_format"}},
		"bad event type": {map[string]any{"event_type": "audit"}, map[string]string{"/event_type": "invalid_format"}},
	} {
		status, answer := client.call(t, http.MethodPatch, path, token, tc.body)
		if status != http.StatusBadRequest || fmt.Sprint(fieldProblems(t, answer)) != fmt.Sprint(tc.want) {
			t.Errorf("patch %s: expected 400 %v, got %d %v", name, tc.want, status, answer)
		}
	}
}

// A rule saved before conditions and targets were validated is described,
// not hidden: the console shows what is wrong and the rule never fires. That
// holds for an earlier condition that only looks like today's form, while the
// same text stored by this version reads as its clause.
func TestLegacyAlertRulesCarryTheirErrors(t *testing.T) {
	const looksCurrent = `v2:hook equals "sql"`
	earlier := openAPIAlertRule(control.AlertRule{Condition: looksCurrent, LegacyCondition: true, Target: "https://hooks.example.test/a"}, alertTargetAccess{canManage: true})
	if earlier.ConditionError == nil || *earlier.ConditionError != "Condition 1 is not written as field, operator and value." ||
		earlier.RawCondition == nil || *earlier.RawCondition != looksCurrent || len(earlier.Conditions) != 0 {
		t.Fatalf("an earlier %s: %+v", looksCurrent, earlier)
	}
	current := openAPIAlertRule(control.AlertRule{Condition: looksCurrent, Target: "https://hooks.example.test/a"}, alertTargetAccess{canManage: true})
	if current.ConditionError != nil || len(current.Conditions) != 1 || current.Conditions[0] != (generated.AlertCondition{Field: "hook", Operator: "equals", Value: "sql"}) {
		t.Fatalf("this version's %s: %+v", looksCurrent, current)
	}
	legacy := openAPIAlertRule(control.AlertRule{ID: "alr_old", Name: "Old", EventType: "attack", Severity: "high", Condition: "colour == red", Target: "security-operations"}, alertTargetAccess{canManage: true})
	if legacy.ConditionError == nil || *legacy.ConditionError != `Condition 1 names the unknown field "colour".` ||
		legacy.RawCondition == nil || *legacy.RawCondition != "colour == red" || legacy.Conditions == nil || len(legacy.Conditions) != 0 {
		t.Fatalf("condition: %+v", legacy)
	}
	if legacy.TargetError == nil || *legacy.TargetError != "The target must be an http or https URL." || legacy.Target != "security-operations" {
		t.Fatalf("target: %+v", legacy)
	}
	readable := openAPIAlertRule(control.AlertRule{Condition: "hook prefix sq && event_type == attack", Target: "https://hooks.example.test/a"}, alertTargetAccess{canManage: true})
	if readable.ConditionError != nil || readable.RawCondition != nil || readable.TargetError != nil || len(readable.Conditions) != 2 ||
		readable.Conditions[0] != (generated.AlertCondition{Field: "hook", Operator: "starts_with", Value: "sq"}) ||
		readable.Conditions[1] != (generated.AlertCondition{Field: "type", Operator: "equals", Value: "attack"}) {
		t.Fatalf("readable: %+v", readable)
	}
}

func TestWebhookTargetsAreRedactedWithoutManageAlertRules(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	_, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", admin, alertRuleBody(map[string]any{"conditions": []any{}}))
	id := stringValue(t, created, "id")
	client.ingestAttack(t, "sql", "high")
	_, viewerToken := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, nil)
	_, engineerToken := client.createUser(t, "engineer@example.test", []control.Role{control.RoleSecurityEngineer}, nil)
	const full, redacted = "https://hooks.example.test/services/T0/B0/secret", "https://hooks.example.test/…"

	for name, tc := range map[string]struct{ token, want string }{"admin": {admin, full}, "engineer": {engineerToken, full}, "viewer": {viewerToken, redacted}} {
		_, one := client.call(t, http.MethodGet, "/api/v1/alert-rules/"+id, tc.token, nil)
		_, list := client.call(t, http.MethodGet, "/api/v1/alert-rules", tc.token, nil)
		_, deliveries := client.call(t, http.MethodGet, "/api/v1/alert-deliveries", tc.token, nil)
		for what, got := range map[string]any{
			"get": one["target"], "list": arrayValue(t, list, "items")[0].(map[string]any)["target"], "deliveries": arrayValue(t, deliveries, "items")[0].(map[string]any)["target"],
		} {
			if got != tc.want {
				t.Errorf("%s %s: expected %q, got %v", name, what, tc.want, got)
			}
		}
	}
	if status, _ := client.call(t, http.MethodPost, "/api/v1/alert-rules", viewerToken, alertRuleBody(nil)); status != http.StatusForbidden {
		t.Fatalf("a viewer cannot create rules: %d", status)
	}
}

func TestAlertTargetTestUsesTheDeliveryTransportAndStoresNoDelivery(t *testing.T) {
	var mu sync.Mutex
	var received []map[string]any
	statusToReturn := http.StatusOK
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		received = append(received, payload)
		status := statusToReturn
		mu.Unlock()
		w.WriteHeader(status)
	}))
	defer webhook.Close()

	// The default transport refuses private addresses, as deliveries do.
	blocked := newTestClient(t)
	token := blocked.login(t)
	status, answer := blocked.call(t, http.MethodPost, "/api/v1/alert-rules/test", token, map[string]any{"target": webhook.URL})
	if message, _ := answer["error"].(string); status != http.StatusOK || answer["delivered"] != false || !strings.Contains(message, "blocked") || strings.Contains(message, webhook.URL) || answer["status_code"] != nil {
		t.Fatalf("a private target is refused without reaching it: %d %v", status, answer)
	}
	mu.Lock()
	reached := len(received)
	mu.Unlock()
	if reached != 0 {
		t.Fatal("the private target was reached")
	}

	store := testMemoryStore(func() time.Time { return time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC) })
	server := NewServer(store, discardLogger()).WithAlertWebhook(newTestAlertWorker(t, store, AlertDeliveryWorkerOptions{AllowPrivateTargets: true}))
	client := newTestClientWithServer(t, server)
	token = client.login(t)
	status, answer = client.call(t, http.MethodPost, "/api/v1/alert-rules/test", token, map[string]any{"target": webhook.URL + "/hook"})
	if status != http.StatusOK || answer["delivered"] != true || answer["status_code"] != float64(200) || answer["error"] != nil || answer["duration_ms"] == nil {
		t.Fatalf("delivered: %d %v", status, answer)
	}
	mu.Lock()
	if len(received) != 1 || received[0]["test"] != true || received[0]["alert_rule_name"] == "" || received[0]["event_type"] != "attack" {
		t.Fatalf("the target receives a sample notification marked as a test: %v", received)
	}
	statusToReturn = http.StatusInternalServerError
	mu.Unlock()
	status, answer = client.call(t, http.MethodPost, "/api/v1/alert-rules/test", token, map[string]any{"target": webhook.URL})
	if status != http.StatusOK || answer["delivered"] != false || answer["status_code"] != float64(500) || answer["error"] == nil {
		t.Fatalf("a failing target is reported, not raised: %d %v", status, answer)
	}
	mu.Lock()
	statusToReturn = http.StatusNotFound
	mu.Unlock()
	if _, answer = client.call(t, http.MethodPost, "/api/v1/alert-rules/test", token, map[string]any{"target": webhook.URL}); answer["status_code"] != float64(404) || answer["delivered"] != false {
		t.Fatalf("a client error is reported with its status: %v", answer)
	}
	if deliveries, err := client.store.ListAlertDeliveries(t.Context()); err != nil || len(deliveries) != 0 {
		t.Fatalf("a test is not a delivery: %v %v", deliveries, err)
	}
	// The test is audited, with the scheme and host of the target only.
	logs, err := client.store.ListAuditLogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var audited []string
	for _, entry := range logs {
		if entry.Action == "alert_target.test" {
			audited = append(audited, entry.Resource)
		}
	}
	host := strings.TrimPrefix(webhook.URL, "http://")
	if len(audited) != 3 || audited[0] != "http://"+host+"/…" || audited[1] != audited[0] || audited[2] != audited[0] {
		t.Fatalf("each test is audited with the target's host only: %v", audited)
	}

	for name, target := range map[string]string{"ftp": "ftp://hooks.example.test", "credentials": "https://u:p@hooks.example.test", "blank": ""} {
		if status, answer := client.call(t, http.MethodPost, "/api/v1/alert-rules/test", token, map[string]any{"target": target}); status != http.StatusBadRequest || fieldProblems(t, answer)["/target"] == "" {
			t.Errorf("%s target must be refused with a field error: %d %v", name, status, answer)
		}
	}
	unreachable := httptest.NewServer(nil)
	address := unreachable.URL
	unreachable.Close()
	if _, answer = client.call(t, http.MethodPost, "/api/v1/alert-rules/test", token, map[string]any{"target": address}); answer["delivered"] != false || answer["error"] == nil || strings.Contains(fmt.Sprint(answer["error"]), address) {
		t.Fatalf("a target nobody listens on is reported without its URL: %v", answer)
	}
}

// The worker records why a send failed by what went wrong, naming the target
// by scheme and host: nothing of a URL's path, query or user information,
// where webhook credentials live, reaches the error, nor the address a host
// resolved to inside the network, nor a scheme that is not http or https.
func TestDeliveryErrorsNameTheTargetByOriginOnly(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer failing.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.test/SECRET", http.StatusFound)
	}))
	defer redirecting.Close()
	release := make(chan struct{})
	stalling := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer stalling.Close()
	defer close(release)
	refusing := httptest.NewServer(nil)
	refusingHost := strings.TrimPrefix(refusing.URL, "http://")
	refusing.Close()
	host := func(server *httptest.Server) string { return strings.TrimPrefix(server.URL, "http://") }
	const secret = "/services/SECRET?token=SECRET#SECRET"
	withSecret := func(base string) string {
		return strings.Replace(base, "http://", "http://user:SECRET@", 1) + secret
	}

	store := control.NewMemoryStore(time.Now)
	open := newTestAlertWorker(t, store, AlertDeliveryWorkerOptions{AllowPrivateTargets: true, RequestTimeout: 200 * time.Millisecond})
	guarded := newTestAlertWorker(t, store, AlertDeliveryWorkerOptions{})
	guarded.lookupIPAddr = func(_ context.Context, name string) ([]net.IPAddr, error) {
		if name == "metadata.example.test" {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	for _, tc := range []struct {
		worker    *AlertDeliveryWorker
		target    string
		status    string
		lastError string
	}{
		{open, withSecret(failing.URL), "queued", "the http target " + host(failing) + " answered HTTP 502"},
		{open, withSecret(redirecting.URL), "failed", "the http target " + host(redirecting) + " answered with a redirect (HTTP 302), which is not followed"},
		{open, withSecret(stalling.URL), "queued", "the http target " + host(stalling) + " did not answer in time"},
		{open, withSecret("http://" + refusingHost), "queued", "the http target " + refusingHost + " refused the connection"},
		{guarded, "https://user:SECRET@nowhere.example.test" + secret, "queued", "the https target nowhere.example.test could not be resolved"},
		{guarded, "https://metadata.example.test:8443" + secret, "failed", "the https target metadata.example.test:8443 is at a blocked address"},
		{guarded, "http://127.0.0.1:1" + secret, "failed", "the http target 127.0.0.1:1 is at a blocked address"},
		{guarded, "ftp://user:SECRET@hooks.example.test" + secret, "failed", "alert target must be an http or https webhook URL"},
		{guarded, "SECRET:hooks.example.test" + secret, "failed", "alert target must be an http or https webhook URL"},
	} {
		status, lastError, _ := tc.worker.deliver(t.Context(), control.AlertDelivery{ID: "adl_1", Target: tc.target})
		if status != tc.status || lastError != tc.lastError {
			t.Errorf("%s:\n got %s %q\nwant %s %q", tc.target, status, lastError, tc.status, tc.lastError)
		}
	}
}

func TestAlertDeliveriesFilterAndPageThroughTheAPI(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	other, _ := client.createApplication(t, "Other app")
	_, critical := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{"name": "Critical", "conditions": []any{map[string]any{"field": "severity", "operator": "equals", "value": "critical"}}}))
	_, everything := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{"name": "Everything", "conditions": []any{}}))
	for i := 0; i < 3; i++ {
		client.ingestAttack(t, "sql", "critical")
	}
	client.ingestAttack(t, "sql", "low")
	if _, err := client.store.IngestEvent(t.Context(), control.SecurityEvent{Type: "attack", ApplicationID: other.ID, EnvironmentID: "env_x", AgentID: "agt_x", Severity: "low", Message: "elsewhere"}); err != nil {
		t.Fatal(err)
	}

	get := func(query string) map[string]any {
		status, answer := client.call(t, http.MethodGet, "/api/v1/alert-deliveries"+query, token, nil)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %v", query, status, answer)
		}
		return answer
	}
	count := func(query string) int { return len(arrayValue(t, get(query), "items")) }
	criticalID, everythingID := critical["id"].(string), everything["id"].(string)
	if got := count(""); got != 3+5 {
		t.Fatalf("all deliveries: %d", got)
	}
	if count("?rule_id="+criticalID) != 3 || count("?rule_id="+everythingID) != 5 || count("?application_id=app_default") != 7 || count("?application_id="+other.ID) != 1 {
		t.Fatal("rule and application filters")
	}
	if count("?status=queued") != 8 || count("?status=delivered") != 0 || count("?status=failed&rule_id="+criticalID) != 0 {
		t.Fatal("status filter")
	}

	var seen []string
	query := "?rule_id=" + everythingID + "&limit=2"
	for pages := 0; ; pages++ {
		page := get(query)
		items := arrayValue(t, page, "items")
		for _, item := range items {
			seen = append(seen, item.(map[string]any)["id"].(string))
		}
		next, more := page["next_cursor"].(string)
		if !more {
			if len(items) != 1 {
				t.Fatalf("the last page holds the remainder: %d", len(items))
			}
			break
		}
		if len(items) != 2 || pages > 5 {
			t.Fatalf("a full page carries a cursor: %d items, page %d", len(items), pages)
		}
		query = "?rule_id=" + everythingID + "&limit=2&cursor=" + next
	}
	unique := map[string]bool{}
	for _, id := range seen {
		unique[id] = true
	}
	if len(seen) != 5 || len(unique) != 5 {
		t.Fatalf("paging walks every delivery once: %v", seen)
	}

	page := get("?rule_id=" + everythingID + "&limit=2")
	cursor := page["next_cursor"].(string)
	for name, query := range map[string]string{
		"garbage":             "?cursor=not-a-cursor",
		"other rule":          "?rule_id=" + criticalID + "&limit=2&cursor=" + cursor,
		"other status":        "?rule_id=" + everythingID + "&status=queued&limit=2&cursor=" + cursor,
		"other application":   "?rule_id=" + everythingID + "&application_id=app_default&limit=2&cursor=" + cursor,
		"limit of zero":       "?limit=0",
		"limit above the cap": "?limit=201",
	} {
		if status, answer := client.call(t, http.MethodGet, "/api/v1/alert-deliveries"+query, token, nil); status != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d %v", name, status, answer)
		}
	}
}

func TestDisablingOrDeletingARuleThroughTheAPICancelsQueuedDeliveries(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	newRule := func(name string) string {
		_, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{"name": name, "conditions": []any{}}))
		return created["id"].(string)
	}
	paused, removed := newRule("Paused"), newRule("Removed")
	client.ingestAttack(t, "sql", "high")
	if status, _ := client.call(t, http.MethodPatch, "/api/v1/alert-rules/"+paused, token, map[string]any{"enabled": false}); status != http.StatusOK {
		t.Fatal("disable")
	}
	if status, _ := client.call(t, http.MethodDelete, "/api/v1/alert-rules/"+removed, token, nil); status != http.StatusNoContent {
		t.Fatal("delete")
	}
	client.ingestAttack(t, "sql", "high")
	_, answer := client.call(t, http.MethodGet, "/api/v1/alert-deliveries", token, nil)
	items := arrayValue(t, answer, "items")
	if len(items) != 2 {
		t.Fatalf("neither rule may fire after it was disabled or deleted: %v", items)
	}
	for _, item := range items {
		delivery := item.(map[string]any)
		if delivery["status"] != "cancelled" || delivery["last_error"] != nil {
			t.Fatalf("queued deliveries are cancelled, without an English reason: %v", delivery)
		}
	}
	if item := items[0].(map[string]any); item["alert_rule_name"] == "Removed" && item["alert_rule_id"] != nil {
		t.Fatalf("a deleted rule's deliveries do not name its id: %v", item)
	}
}

// Organization-wide rules reach every user read-only; an application-scoped
// user changes only the rules of the applications it may manage.
func TestScopedUsersSeeOrganizationAlertRulesButChangeOnlyTheirOwn(t *testing.T) {
	f := newScopeFixture(t)
	ownRule := f.client.createAlertRule(t, control.AlertRule{ApplicationID: "app_default", Name: "Own alert", EventType: "attack", Severity: "high", Target: "https://hooks.example.test/c"})
	rule := func(id string) string { return "/api/v1/alert-rules/" + id }
	type result struct {
		name, method, path string
		body               any
		status             int
		denied             int
	}
	for _, tc := range []result{
		{"read an organization rule", http.MethodGet, rule(f.orgRule), nil, http.StatusOK, 0},
		{"read an own rule", http.MethodGet, rule(ownRule), nil, http.StatusOK, 0},
		{"read another application's rule", http.MethodGet, rule(f.rule), nil, http.StatusNotFound, 0},
		{"read a missing rule", http.MethodGet, rule("alr_missing"), nil, http.StatusNotFound, 0},
		{"list", http.MethodGet, "/api/v1/alert-rules", nil, http.StatusOK, 0},
		{"list another application", http.MethodGet, "/api/v1/alert-rules?application_id=" + f.app, nil, http.StatusNotFound, 0},
		{"patch an organization rule", http.MethodPatch, rule(f.orgRule), map[string]any{"name": "x"}, http.StatusForbidden, 1},
		{"delete an organization rule", http.MethodDelete, rule(f.orgRule), nil, http.StatusForbidden, 1},
		{"patch another application's rule", http.MethodPatch, rule(f.rule), map[string]any{"name": "x"}, http.StatusForbidden, 1},
		{"delete another application's rule", http.MethodDelete, rule(f.rule), nil, http.StatusForbidden, 1},
		{"create an organization rule", http.MethodPost, "/api/v1/alert-rules", alertRuleBody(nil), http.StatusForbidden, 1},
		{"create in another application", http.MethodPost, "/api/v1/alert-rules", alertRuleBody(map[string]any{"application_id": f.app}), http.StatusForbidden, 1},
		{"create in an own application", http.MethodPost, "/api/v1/alert-rules", alertRuleBody(map[string]any{"application_id": "app_default"}), http.StatusCreated, 0},
		{"patch an own rule", http.MethodPatch, rule(ownRule), map[string]any{"name": "Renamed"}, http.StatusOK, 0},
		{"delete an own rule", http.MethodDelete, rule(ownRule), nil, http.StatusNoContent, 0},
		{"deliveries of an organization rule", http.MethodGet, "/api/v1/alert-deliveries?rule_id=" + f.orgRule, nil, http.StatusOK, 0},
		{"deliveries of another application's rule", http.MethodGet, "/api/v1/alert-deliveries?rule_id=" + f.rule, nil, http.StatusNotFound, 0},
		{"deliveries of another application", http.MethodGet, "/api/v1/alert-deliveries?application_id=" + f.app, nil, http.StatusNotFound, 0},
		{"deliveries of an own application", http.MethodGet, "/api/v1/alert-deliveries?application_id=app_default", nil, http.StatusOK, 0},
		{"test a target without an application", http.MethodPost, "/api/v1/alert-rules/test", map[string]any{"target": "https://hooks.example.test/t"}, http.StatusForbidden, 1},
		{"test a target for another application", http.MethodPost, "/api/v1/alert-rules/test", map[string]any{"target": "https://hooks.example.test/t", "application_id": f.app}, http.StatusForbidden, 1},
		{"test a target for an own application", http.MethodPost, "/api/v1/alert-rules/test", map[string]any{"target": "https://hooks.example.test/t", "application_id": "app_default"}, http.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operation := map[string]string{http.MethodPatch: "UpdateAlertRule", http.MethodDelete: "DeleteAlertRule", http.MethodPost: "CreateAlertRule"}[tc.method]
			if strings.HasSuffix(tc.path, "/test") {
				operation = "TestAlertTarget"
			}
			before := f.deniedWrites(t, operation)
			rec := f.client.raw(t, tc.method, tc.path, f.token, nil, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("expected %d, got %d: %s", tc.status, rec.Code, rec.Body.String())
			}
			if denied := f.deniedWrites(t, operation) - before; denied != tc.denied {
				t.Fatalf("expected %d access.denied entries, got %d", tc.denied, denied)
			}
		})
	}
	// What a scoped user lists: its own and the organization's, not other applications'.
	_, list := f.client.call(t, http.MethodGet, "/api/v1/alert-rules", f.token, nil)
	var names []string
	for _, item := range arrayValue(t, list, "items") {
		names = append(names, item.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "Critical SQL,Organization alert" {
		t.Fatalf("expected the new own rule and the organization rule, got %v", names)
	}
	if rec := f.client.raw(t, http.MethodGet, "/api/v1/alert-rules/"+f.orgRule, f.token, nil, nil); !bytes.Contains(rec.Body.Bytes(), []byte(`"Organization alert"`)) {
		t.Fatalf("the organization rule is readable: %s", rec.Body.String())
	}
}

// A webhook URL is shown in full only to a caller who may manage alert rules
// and whose scope allows the rule's application, so a security engineer limited
// to one application never reads an organization-wide rule's secret, not from
// the rule, not from its deliveries, not after the rule was deleted.
func TestScopedSecurityEngineersDoNotReadOrganizationWebhookSecrets(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	_, scoped := client.createUser(t, "scoped-engineer@example.test", []control.Role{control.RoleSecurityEngineer}, []string{"app_default"})
	_, unrestricted := client.createUser(t, "engineer@example.test", []control.Role{control.RoleSecurityEngineer}, nil)
	_, viewer := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, nil)
	const orgSecret, ownSecret = "https://hooks.example.test/services/ORG-SECRET", "https://hooks.example.test/services/OWN-SECRET"
	_, org := client.call(t, http.MethodPost, "/api/v1/alert-rules", admin, alertRuleBody(map[string]any{"name": "Organization", "conditions": []any{}, "target": orgSecret}))
	_, own := client.call(t, http.MethodPost, "/api/v1/alert-rules", admin, alertRuleBody(map[string]any{"name": "Own", "application_id": "app_default", "conditions": []any{}, "target": ownSecret}))
	orgID, ownID := org["id"].(string), own["id"].(string)
	client.ingestAttack(t, "sql", "high")

	const redacted = "https://hooks.example.test/…"
	targets := func(token string, rules ...string) map[string]string {
		got := map[string]string{}
		for _, id := range rules {
			_, one := client.call(t, http.MethodGet, "/api/v1/alert-rules/"+id, token, nil)
			got["get "+one["name"].(string)] = one["target"].(string)
		}
		_, list := client.call(t, http.MethodGet, "/api/v1/alert-rules", token, nil)
		for _, item := range arrayValue(t, list, "items") {
			rule := item.(map[string]any)
			got["list "+rule["name"].(string)] = rule["target"].(string)
		}
		_, deliveries := client.call(t, http.MethodGet, "/api/v1/alert-deliveries", token, nil)
		for _, item := range arrayValue(t, deliveries, "items") {
			delivery := item.(map[string]any)
			got["delivery of "+delivery["alert_rule_name"].(string)] = delivery["target"].(string)
		}
		return got
	}
	full := map[string]string{"get Organization": orgSecret, "list Organization": orgSecret, "delivery of Organization": orgSecret, "get Own": ownSecret, "list Own": ownSecret, "delivery of Own": ownSecret}
	hidden := map[string]string{"get Organization": redacted, "list Organization": redacted, "delivery of Organization": redacted, "get Own": redacted, "list Own": redacted, "delivery of Own": redacted}
	scopedWants := map[string]string{"get Organization": redacted, "list Organization": redacted, "delivery of Organization": redacted, "get Own": ownSecret, "list Own": ownSecret, "delivery of Own": ownSecret}
	for name, tc := range map[string]struct {
		token string
		want  map[string]string
	}{"admin": {admin, full}, "unrestricted engineer": {unrestricted, full}, "scoped engineer": {scoped, scopedWants}, "viewer": {viewer, hidden}} {
		if got := targets(tc.token, orgID, ownID); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", name, got, tc.want)
		}
	}

	// History outlives its rule and keeps the rule's owner.
	for _, id := range []string{orgID, ownID} {
		if status, _ := client.call(t, http.MethodDelete, "/api/v1/alert-rules/"+id, admin, nil); status != http.StatusNoContent {
			t.Fatalf("delete %s: %d", id, status)
		}
	}
	for name, tc := range map[string]struct {
		token string
		want  map[string]string
	}{
		"admin":           {admin, map[string]string{"delivery of Organization": orgSecret, "delivery of Own": ownSecret}},
		"scoped engineer": {scoped, map[string]string{"delivery of Organization": redacted, "delivery of Own": ownSecret}},
		"viewer":          {viewer, map[string]string{"delivery of Organization": redacted, "delivery of Own": redacted}},
	} {
		if got := targets(tc.token); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s after the rules were deleted:\n got %v\nwant %v", name, got, tc.want)
		}
	}
}

// A caller who may not see a rule's whole target reads the errors this
// version's worker words, which name the target by scheme and host only. An
// error an earlier version recorded can hold the whole URL, in any shape the
// HTTP client or a target produced, so that caller reads it only if it is one
// of that version's plain texts, exactly; any other is withheld, whatever its
// spelling. A caller who may see the target reads every error as recorded.
func TestDeliveryErrorsRecordedEarlierAreWithheldFromWhoMayNotSeeTheTarget(t *testing.T) {
	earlier := []string{
		`Post "https://hooks.example.test/services/T0/B0/SECRET?token=abc": dial tcp 192.0.2.1:443: connect: connection refused`,
		`Post 'https://hooks.example.test/it's/SECRET': EOF`,
		`Post "https://hooks.example.test/a\"b/SECRET": EOF`,
		`Post "https://hooks.example.test/a b/SECRET": EOF`,
		`parse "https://[::1/SECRET": missing ']' in host`,
		`Post "https://a.example.test/SECRET": redirect to http://b.example.test/SECRET`,
		`callback=https%3A%2F%2Fhooks.example.test%2Fservices%2FSECRET`,
		`callback=HTTPS%3a%2F%2Fhooks.example.test%2fSECRET`,
		`Post "HTTPS://HOOKS.EXAMPLE.TEST/SECRET": EOF`,
		`callback=https%3A//hooks.example.test/send?token=SECRET`,
		`callback=https:%2F%2Fhooks.example.test/send?token=SECRET`,
		`callback=https%253A%252F%252Fhooks.example.test%252FSECRET`,
		`callback=//user:SECRET@hooks.example.test/send`,
		`unsupported alert target scheme "SECRET"`,
		"webhook returned HTTP 500\nPost \"https://hooks.example.test/SECRET\": EOF",
		`Post "https://hooks.example.test/SECRET": webhook returned HTTP 500`,
		`webhook redirect blocked (HTTP 302) to https://hooks.example.test/SECRET`,
	}
	earlierPlain := []string{"webhook returned HTTP 503", "webhook redirect blocked (HTTP 302)", "alert target must be an http or https webhook URL"}
	const sanitized = "the https target hooks.example.test answered HTTP 500"
	store := &recordedEarlier{Store: testMemoryStore(func() time.Time { return time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC) }), ids: map[string]bool{}}
	client := newTestClientWithServer(t, NewServer(store, discardLogger()))
	admin := client.login(t)
	client.call(t, http.MethodPost, "/api/v1/alert-rules", admin, alertRuleBody(map[string]any{"conditions": []any{}}))
	recorded := append(append(slices.Clone(earlier), earlierPlain...), sanitized)
	for range recorded {
		client.ingestAttack(t, "sql", "high")
	}
	claimed, err := store.ClaimAlertDeliveries(t.Context(), "worker-a", 100, time.Minute)
	if err != nil || len(claimed) != len(recorded) {
		t.Fatalf("claim: %d %v", len(claimed), err)
	}
	for i, delivery := range claimed {
		if err := store.BeginAlertDispatch(t.Context(), "worker-a", delivery.ID, time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, err := store.CompleteAlertDelivery(t.Context(), "worker-a", delivery.ID, "failed", recorded[i], 0); err != nil {
			t.Fatal(err)
		}
		store.ids[delivery.ID] = recorded[i] != sanitized
	}
	_, viewer := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, nil)
	_, scoped := client.createUser(t, "scoped-engineer@example.test", []control.Role{control.RoleSecurityEngineer}, []string{"app_default"})
	_, unrestricted := client.createUser(t, "engineer@example.test", []control.Role{control.RoleSecurityEngineer}, nil)

	read := func(name, token string) (shown []string, withheld int) {
		response := client.raw(t, http.MethodGet, "/api/v1/alert-deliveries?status=failed&limit=200", token, nil, nil)
		var page struct {
			Items []map[string]any `json:"items"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != len(recorded) {
			t.Fatalf("%s: %d %s", name, response.Code, response.Body.String())
		}
		for _, item := range page.Items {
			switch lastError, isText := item["last_error"].(string); {
			case isText && item["last_error_withheld"] == nil:
				shown = append(shown, lastError)
			case item["last_error"] == nil && item["last_error_withheld"] == true:
				withheld++
			default:
				t.Errorf("%s: unexpected error fields %v", name, item)
			}
		}
		slices.Sort(shown)
		return shown, withheld
	}
	// The scoped engineer manages rules, but not this organization-wide one.
	wantShown := append(slices.Clone(earlierPlain), sanitized)
	slices.Sort(wantShown)
	for name, token := range map[string]string{"viewer": viewer, "scoped engineer": scoped} {
		if shown, withheld := read(name, token); !slices.Equal(shown, wantShown) || withheld != len(earlier) {
			t.Errorf("%s reads %q and has %d withheld, want %q and %d", name, shown, withheld, wantShown, len(earlier))
		}
	}
	slices.Sort(recorded)
	for name, token := range map[string]string{"admin": admin, "unrestricted engineer": unrestricted} {
		if shown, withheld := read(name, token); !slices.Equal(shown, recorded) || withheld != 0 {
			t.Errorf("%s may see the target, so reads every error as recorded:\n got %q, %d withheld\nwant %q", name, shown, withheld, recorded)
		}
	}
}

// recordedEarlier is a store whose listed deliveries in ids read as Postgres
// reads an error that an earlier version recorded.
type recordedEarlier struct {
	control.Store
	ids map[string]bool
}

func (s *recordedEarlier) ListAlertDeliveries(ctx context.Context, queries ...control.AlertDeliveryQuery) ([]control.AlertDelivery, error) {
	deliveries, err := s.Store.ListAlertDeliveries(ctx, queries...)
	for i := range deliveries {
		if s.ids[deliveries[i].ID] {
			deliveries[i].LastErrorSanitized = false
		}
	}
	return deliveries, err
}

func TestDeliveryStatusFilterKnowsCancelledAndRefusesOtherValues(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	_, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{"conditions": []any{}}))
	client.ingestAttack(t, "sql", "high")
	client.call(t, http.MethodPatch, "/api/v1/alert-rules/"+created["id"].(string), token, map[string]any{"enabled": false})
	for status, want := range map[string]int{"cancelled": 1, "queued": 0, "failed": 0, "delivered": 0} {
		code, answer := client.call(t, http.MethodGet, "/api/v1/alert-deliveries?status="+status, token, nil)
		if got := len(arrayValue(t, answer, "items")); code != http.StatusOK || got != want {
			t.Errorf("status=%s: expected %d deliveries, got %d (%d)", status, want, got, code)
		}
	}
	for _, status := range []string{"sent", "CANCELLED", "dispatching"} {
		code, answer := client.call(t, http.MethodGet, "/api/v1/alert-deliveries?status="+status, token, nil)
		if code != http.StatusBadRequest || fieldProblems(t, answer)["/status"] != "invalid_format" {
			t.Errorf("status=%s must be refused with a field error, got %d %v", status, code, answer)
		}
	}
}

// Filters are trimmed once, before the store and before the cursor binds them,
// so both stores and every spelling of a filter see the same list.
// An id filter is authorized as written and used as written. One with
// whitespace in it names no id, so it is refused for every caller, before the
// caller's scope is consulted, and a canonical filter pages on.
func TestPaddedIdFiltersAreRefusedNotTrimmed(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	_, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", admin, alertRuleBody(map[string]any{"application_id": "app_default", "conditions": []any{}}))
	id := created["id"].(string)
	for range 3 {
		client.ingestAttack(t, "sql", "high")
	}
	_, scoped := client.createUser(t, "scoped-engineer@example.test", []control.Role{control.RoleSecurityEngineer}, []string{"app_default"})
	for _, token := range []string{scoped, admin} {
		for query, member := range map[string]string{
			"/api/v1/alert-deliveries?rule_id=%20" + id:                      "/rule_id",
			"/api/v1/alert-deliveries?rule_id=" + id + "%09":                 "/rule_id",
			"/api/v1/alert-deliveries?application_id=%20app_default%20":      "/application_id",
			"/api/v1/alert-rules?application_id=app_default%0A":              "/application_id",
			"/api/v1/events?application_id=app_default&agent_id=%20agt_live": "/agent_id",
			"/api/v1/events?application_id=app_default&policy_id=pol%20x":    "/policy_id",
			"/api/v1/agents?application_id=app_default&environment_id=%20e":  "/environment_id",
		} {
			code, answer := client.call(t, http.MethodGet, query, token, nil)
			if code != http.StatusBadRequest || fieldProblems(t, answer)[member] != "invalid_format" {
				t.Errorf("%s is refused at %s: %d %v", query, member, code, answer)
			}
		}
	}
	canonical := "/api/v1/alert-deliveries?rule_id=" + id + "&application_id=app_default&limit=2"
	code, page := client.call(t, http.MethodGet, canonical, scoped, nil)
	if got := len(arrayValue(t, page, "items")); code != http.StatusOK || got != 2 {
		t.Fatalf("the scoped engineer reads its application's deliveries: %d %d", code, got)
	}
	code, next := client.call(t, http.MethodGet, canonical+"&cursor="+page["next_cursor"].(string), scoped, nil)
	if got := len(arrayValue(t, next, "items")); code != http.StatusOK || got != 1 || next["next_cursor"] != nil {
		t.Errorf("the cursor continues the list: %d %d %v", code, got, next)
	}
	if code, rules := client.call(t, http.MethodGet, "/api/v1/alert-rules?application_id=app_default", scoped, nil); code != http.StatusOK || len(arrayValue(t, rules, "items")) != 1 {
		t.Errorf("the canonical rule filter reads: %d %v", code, rules)
	}
}

// The contract lets a condition value carry quotes and spaces at its ends, and
// what is stored reads back, and fires, exactly as submitted.
func TestConditionValuesWithQuotesAndSpacesSurviveTheAPI(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	for _, value := range []string{" sql", "sql ", `"sql"`, `'sql'`, `ends with a quote"`, `back\slash\`} {
		condition := []any{map[string]any{"field": "hook", "operator": "contains", "value": value}}
		status, created := client.call(t, http.MethodPost, "/api/v1/alert-rules", token, alertRuleBody(map[string]any{"name": "Value " + value, "conditions": condition}))
		if status != http.StatusCreated {
			t.Fatalf("%q: %d %v", value, status, created)
		}
		_, fetched := client.call(t, http.MethodGet, "/api/v1/alert-rules/"+created["id"].(string), token, nil)
		if fmt.Sprint(fetched["conditions"]) != fmt.Sprint(condition) || fetched["condition_error"] != nil {
			t.Errorf("%q: expected the value back as submitted, got %v", value, fetched)
		}
		client.ingestAttack(t, "x"+value+"x", "high")
		if _, answer := client.call(t, http.MethodGet, "/api/v1/alert-deliveries?rule_id="+created["id"].(string), token, nil); len(arrayValue(t, answer, "items")) != 1 {
			t.Errorf("%q: an event that contains the value fires the rule", value)
		}
	}
}
