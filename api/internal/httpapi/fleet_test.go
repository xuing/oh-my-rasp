package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not a JSON object: %v; %s", err, rec.Body.String())
	}
	return body
}

func requireStatus(t *testing.T, label string, rec *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("%s: expected %d, got %d: %s", label, status, rec.Code, rec.Body.String())
	}
	return decodeBody(t, rec)
}

// requireFields checks a 400 or 409 body's field problems as "path code".
func requireFields(t *testing.T, label string, body map[string]any, want ...string) {
	t.Helper()
	raw, _ := body["fields"].([]any)
	var got []string
	for _, item := range raw {
		field := item.(map[string]any)
		got = append(got, field["path"].(string)+" "+field["code"].(string))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s: fields %v, want %v; body %#v", label, got, want, body)
	}
}

var logRuleBody = map[string]any{"name": "Log exec", "hook": "command", "action": "log", "expression": "message contains exec"}

func TestPolicyVersionsAnswerCreatedOrExisting(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	created := requireStatus(t, "create", client.raw(t, http.MethodPost, "/api/v1/policies", token, nil, map[string]any{
		"name": "Web", "rules": []any{logRuleBody}, "note": "first",
	}), http.StatusCreated)
	policyID := created["id"].(string)
	versions := created["versions"].([]any)
	if len(versions) != 1 || versions[0].(map[string]any)["note"] != "first" || created["latest_version"].(float64) != 1 {
		t.Fatalf("a created policy has its first version: %#v", created)
	}
	path := "/api/v1/policies/" + policyID

	same := requireStatus(t, "same rules", client.raw(t, http.MethodPost, path+"/versions", token, nil, map[string]any{"based_on_latest": 1, "rules": []any{logRuleBody}}), http.StatusOK)
	if same["version"].(float64) != 1 || same["policy_id"] != policyID {
		t.Fatalf("same rules answer the existing version: %#v", same)
	}
	other := map[string]any{"name": "Block exec", "hook": "command", "action": "block", "expression": "message contains exec"}
	next := requireStatus(t, "other rules", client.raw(t, http.MethodPost, path+"/versions", token, nil, map[string]any{"based_on_latest": 1, "rules": []any{other}}), http.StatusCreated)
	if next["version"].(float64) != 2 || next["created_by"].(map[string]any)["kind"] != "user" {
		t.Fatalf("other rules make version 2: %#v", next)
	}
	empty := requireStatus(t, "empty rules", client.raw(t, http.MethodPost, path+"/versions", token, nil, map[string]any{"based_on_latest": 2, "rules": []any{}}), http.StatusBadRequest)
	requireFields(t, "empty rules", empty, "/rules too_short")
	bad := map[string]any{"name": "Bad", "hook": "command", "type": "declarative", "action": "block", "expression": "", "when": []any{map[string]any{"field": "arg", "op": "matches", "value": "("}}}
	invalid := requireStatus(t, "bad predicate", client.raw(t, http.MethodPost, path+"/versions", token, nil, map[string]any{"based_on_latest": 2, "rules": []any{logRuleBody, bad}}), http.StatusBadRequest)
	requireFields(t, "bad predicate", invalid, "/rules/1/when/0/value invalid_format")

	validation := requireStatus(t, "validate", client.raw(t, http.MethodPost, "/api/v1/policies/validate", token, nil, map[string]any{"rules": []any{logRuleBody, bad}}), http.StatusOK)
	problems := validation["problems"].([]any)
	if validation["valid"] != false || len(problems) != 1 || problems[0].(map[string]any)["path"] != "/rules/1/when/0/value" {
		t.Fatalf("validation reports the same problem as version creation: %#v", validation)
	}

	requireStatus(t, "restore defaults", client.raw(t, http.MethodPost, path+"/restore-default", token, nil, map[string]any{"based_on_latest": 2}), http.StatusCreated)
	again := requireStatus(t, "restore defaults again", client.raw(t, http.MethodPost, path+"/restore-default", token, nil, map[string]any{"based_on_latest": 3}), http.StatusOK)
	if again["version"].(float64) != 3 {
		t.Fatalf("restoring defaults again answers version 3: %#v", again)
	}
	logging := requireStatus(t, "restore defaults to log", client.raw(t, http.MethodPost, path+"/restore-default", token, nil, map[string]any{"based_on_latest": 3, "action": "log"}), http.StatusCreated)
	if rule := logging["rules"].([]any)[0].(map[string]any); rule["action"] != "log" {
		t.Fatalf("the restored rules only log: %#v", rule)
	}
	requireStatus(t, "create from defaults to log", client.raw(t, http.MethodPost, "/api/v1/policies", token, nil, map[string]any{"name": "Watch", "action": "log"}), http.StatusCreated)
	both := requireStatus(t, "an action beside rules", client.raw(t, http.MethodPost, "/api/v1/policies", token, nil, map[string]any{"name": "Both", "action": "log", "rules": []any{logRuleBody}}), http.StatusBadRequest)
	requireFields(t, "an action beside rules", both, "/action not_allowed")
	bare := map[string]any{"name": "Bare", "hook": "sql", "algorithm": "sql_userinput", "action": "block"}
	contradictory := map[string]any{"name": "Never", "hook": "sql", "algorithm": "sql_userinput", "action": "block", "expression": `algorithm == "sql_policy"`}
	never := requireStatus(t, "a rule that can never match", client.raw(t, http.MethodPost, path+"/versions", token, nil, map[string]any{"based_on_latest": 4, "rules": []any{bare, contradictory}}), http.StatusBadRequest)
	requireFields(t, "a rule that can never match", never, "/rules/1/expression conflict")
	version := requireStatus(t, "get version", client.raw(t, http.MethodGet, path+"/versions/1", token, nil, nil), http.StatusOK)
	if rules := version["rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["id"] == "" {
		t.Fatalf("version 1 keeps its rules: %#v", version)
	}
	requireStatus(t, "missing version", client.raw(t, http.MethodGet, path+"/versions/9", token, nil, nil), http.StatusNotFound)
	requireStatus(t, "the highest version", client.raw(t, http.MethodGet, path+"/versions/2147483647", token, nil, nil), http.StatusNotFound)
	requireFields(t, "a version past the contract", requireStatus(t, "a version past the contract",
		client.raw(t, http.MethodGet, path+"/versions/2147483648", token, nil, nil), http.StatusBadRequest), "/version out_of_range")
}

func TestAssignmentConflictsNameOnlyStaleness(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	policyID := client.createPolicy(t, "Assigned", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "x"}})
	change := func(body map[string]any) *httptest.ResponseRecorder {
		return client.raw(t, http.MethodPost, "/api/v1/policy-assignments", token, nil, body)
	}
	appScope := map[string]any{"kind": "application", "application_id": "app_default"}

	canary := requireStatus(t, "canary without fallback", change(map[string]any{"scope": appScope, "action": "assign", "policy_id": policyID, "version": 1, "canary_percent": 10, "expected_revision": 0}), http.StatusConflict)
	requireFields(t, "canary without fallback", canary)
	zero := requireStatus(t, "zero percent", change(map[string]any{"scope": appScope, "action": "assign", "policy_id": policyID, "version": 1, "canary_percent": 0, "expected_revision": 0}), http.StatusBadRequest)
	requireFields(t, "zero percent", zero, "/canary_percent out_of_range")
	row := requireStatus(t, "assign", change(map[string]any{"scope": appScope, "action": "assign", "policy_id": policyID, "version": 1, "expected_revision": 0}), http.StatusCreated)
	if row["canary_percent"].(float64) != 100 || row["baseline"] != nil {
		t.Fatalf("an assignment without a percentage covers every agent: %#v", row)
	}
	stale := requireStatus(t, "stale", change(map[string]any{"scope": appScope, "action": "unassign", "expected_revision": 0}), http.StatusConflict)
	requireFields(t, "stale", stale, "/expected_revision conflict")
	if message := stale["fields"].([]any)[0].(map[string]any)["message"]; message != "is not the current revision" {
		t.Fatalf("a stale revision is not a value in use: %v", message)
	}
	malformed := requireStatus(t, "unassign with a policy", change(map[string]any{"scope": appScope, "action": "unassign", "policy_id": policyID, "expected_revision": 1}), http.StatusBadRequest)
	requireFields(t, "unassign with a policy", malformed, "/policy_id not_allowed")
	for member, body := range map[string]map[string]any{
		"/policy_id":     {"scope": appScope, "action": "unassign", "policy_id": "", "expected_revision": 1},
		"/assignment_id": {"scope": appScope, "action": "unassign", "assignment_id": "", "expected_revision": 1},
	} {
		requireFields(t, "unassign with an empty "+member, requireStatus(t, "unassign with an empty "+member, change(body), http.StatusBadRequest), member+" not_allowed")
		previewed := client.raw(t, http.MethodPost, "/api/v1/policy-assignments/preview", token, nil, body)
		requireFields(t, "preview of an unassign with an empty "+member, requireStatus(t, "preview with an empty "+member, previewed, http.StatusBadRequest), member+" not_allowed")
	}
	oversized := requireStatus(t, "a version past the contract", change(map[string]any{"scope": appScope, "action": "assign", "policy_id": policyID, "version": 2147483648, "expected_revision": 1}), http.StatusBadRequest)
	requireFields(t, "a version past the contract", oversized, "/version out_of_range")

	archive := requireStatus(t, "archive assigned", client.raw(t, http.MethodPatch, "/api/v1/policies/"+policyID, token, nil, map[string]any{"expected_revision": client.revisionAt(t, "/api/v1/policies/"+policyID, token), "archived": true}), http.StatusConflict)
	requireFields(t, "archive assigned", archive)

	list := requireStatus(t, "list", client.raw(t, http.MethodGet, "/api/v1/policy-assignments?application_id=app_default", token, nil, nil), http.StatusOK)
	if list["revision"].(float64) != 1 || len(list["items"].([]any)) != 1 {
		t.Fatalf("list: %#v", list)
	}
	client.registerAgent(t, defaultAppHeaders(), "env_default", "covered")
	coverage := requireStatus(t, "coverage", client.raw(t, http.MethodGet, "/api/v1/policy-coverage?application_id=app_default", token, nil, nil), http.StatusOK)["items"].([]any)
	if len(coverage) != 1 {
		t.Fatalf("one environment: %#v", coverage)
	}
	item := coverage[0].(map[string]any)
	running := item["running"].([]any)
	if item["environment_id"] != "env_default" || item["agents"].(float64) != 1 || item["reporting_only"].(float64) != 0 || item["assignment"].(map[string]any)["id"] != row["id"] ||
		len(running) != 1 || running[0].(map[string]any)["policy"].(map[string]any)["policy_id"] != policyID || running[0].(map[string]any)["agents"].(float64) != 1 {
		t.Fatalf("the environment's agent runs the assigned policy: %#v", item)
	}
	policy := requireStatus(t, "get policy", client.raw(t, http.MethodGet, "/api/v1/policies/"+policyID, token, nil, nil), http.StatusOK)
	if policy["assignment_count"].(float64) != 1 || len(policy["assignments"].([]any)) != 1 {
		t.Fatalf("a policy lists its assignments: %#v", policy)
	}
}

// A restore names an earlier assignment of its own scope. Naming another
// scope's is not found to a preview and refused, and audited, as a change.
func TestRestoringAnotherScopesAssignmentIsRefused(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	policyID := client.createPolicy(t, "Elsewhere", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "x"}})
	installationRow := client.assign(t, installationScope, policyID, 1)
	draft := map[string]any{"scope": map[string]any{"kind": "application", "application_id": "app_default"}, "action": "restore", "assignment_id": installationRow.ID}

	requireStatus(t, "preview", client.raw(t, http.MethodPost, "/api/v1/policy-assignments/preview", token, nil, draft), http.StatusNotFound)
	for _, revision := range []int{1, 0} {
		draft["expected_revision"] = revision
		draft["assignment_id"] = installationRow.ID
		requireStatus(t, fmt.Sprintf("foreign source at revision %d", revision), client.raw(t, http.MethodPost, "/api/v1/policy-assignments", token, nil, draft), http.StatusForbidden)
		draft["assignment_id"] = "pas_missing"
		requireStatus(t, fmt.Sprintf("missing source at revision %d", revision), client.raw(t, http.MethodPost, "/api/v1/policy-assignments", token, nil, draft), http.StatusForbidden)
	}
	if !client.hasAuditAction(t, "access.denied") {
		t.Fatal("refusing a restore of another scope's assignment must be audited")
	}
}

func TestAssignmentHistoryPagesByCursor(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	policyID := client.createPolicy(t, "History", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "x"}}, []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "y"}})
	client.assign(t, applicationScope("app_default"), policyID, 1)
	client.assign(t, applicationScope("app_default"), policyID, 2)
	path := "/api/v1/policy-assignments/history?scope_kind=application&application_id=app_default&limit=1"
	first := requireStatus(t, "first page", client.raw(t, http.MethodGet, path, token, nil, nil), http.StatusOK)
	cursor, _ := first["next_cursor"].(string)
	if len(first["items"].([]any)) != 1 || cursor == "" {
		t.Fatalf("first page: %#v", first)
	}
	rest := requireStatus(t, "second page", client.raw(t, http.MethodGet, path+"&cursor="+url.QueryEscape(cursor), token, nil, nil), http.StatusOK)
	if items := rest["items"].([]any); len(items) != 1 || items[0].(map[string]any)["superseded_at"] == nil || rest["next_cursor"] != nil {
		t.Fatalf("second page: %#v", rest)
	}
	foreign := requireStatus(t, "foreign cursor", client.raw(t, http.MethodGet, "/api/v1/policy-assignments/history?scope_kind=installation&cursor="+url.QueryEscape(cursor), token, nil, nil), http.StatusBadRequest)
	requireFields(t, "foreign cursor", foreign, "/cursor invalid_format")
	missing := requireStatus(t, "missing application", client.raw(t, http.MethodGet, "/api/v1/policy-assignments/history?scope_kind=application", token, nil, nil), http.StatusBadRequest)
	requireFields(t, "missing application", missing, "/application_id required")
}

func TestAgentListFiltersByStatusArrays(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	app := defaultAppHeaders()
	ids := func(query string) []string {
		t.Helper()
		list := requireStatus(t, query, client.raw(t, http.MethodGet, "/api/v1/agents?"+query, token, nil, nil), http.StatusOK)
		var got []string
		for _, item := range list["items"].([]any) {
			got = append(got, item.(map[string]any)["display_name"].(string))
		}
		slices.Sort(got)
		if int(list["total"].(float64)) != len(got) {
			t.Fatalf("%s: total %v for %v", query, list["total"], got)
		}
		return got
	}

	// Agents of one version, one in each policy status: each alternative of
	// the filter must bind, and the statuses it does not name must not.
	unassigned := client.registerAgent(t, app, "env_default", "unassigned")
	policyID := client.createPolicy(t, "Filtered", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "x"}})
	other, otherEnv := client.createApplication(t, "Filtered")
	client.assign(t, applicationScope(other.ID), policyID, 1)
	otherApp := appHeaders(other.ID, other.Secret)
	for name, state := range map[string]map[string]any{
		"in-sync": {"installed_policy_id": policyID, "installed_policy_version": 1},
		"drift":   {"installed_policy_id": policyID, "installed_policy_version": 7},
		"refused": {"installed_policy_id": policyID, "installed_policy_version": 1, "control_write_refused": true},
		"silent":  nil,
		"empty":   {"daemon_version": "1.0.0"},
	} {
		id := client.registerAgent(t, otherApp, otherEnv, name)
		if state != nil {
			client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/"+id+"/heartbeat", otherApp, map[string]any{"status": "online", "runtime_state": state})
		}
	}
	for query, want := range map[string][]string{
		"policy_status=in_sync&policy_status=drift":      {"drift", "in-sync"},
		"policy_status=unassigned&policy_status=refused": {"refused", "unassigned"},
		"policy_status=not_reported":                     {"empty", "silent"},
	} {
		if got := ids(query); !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", query, got, want)
		}
	}

	// Versions against the minimum: each alternative binds, outdated does not.
	if _, err := storetest.EditSystemSettings(client.adminActor(t).In(t.Context()), client.store, control.SystemSettingsChange{AgentMinimumVersion: control.SettingChange{Set: new("1.0.0")}}); err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]string{"nightly": "nightly", "old": "0.9.0"} {
		client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", app, map[string]any{"environment_id": "env_default", "hostname": name, "version": version})
	}
	if got, want := ids("application_id=app_default&version_status=unknown&version_status=current"), []string{"nightly", "unassigned"}; !slices.Equal(got, want) {
		t.Fatalf("version statuses: %v, want %v", got, want)
	}

	plain := unassigned
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/"+plain+"/heartbeat", app, map[string]any{"status": "degraded"})
	agent := requireStatus(t, "get", client.raw(t, http.MethodGet, "/api/v1/agents/"+plain, token, nil, nil), http.StatusOK)
	if agent["status"] != "online" || agent["reported_status"] != "degraded" || agent["policy_status"] != "unassigned" || agent["display_name"] != "unassigned" || agent["registered_at"] == nil {
		t.Fatalf("agent view: %#v", agent)
	}
	bad := requireStatus(t, "unknown policy status", client.raw(t, http.MethodGet, "/api/v1/agents?policy_status=lost", token, nil, nil), http.StatusBadRequest)
	requireFields(t, "unknown policy status", bad, "/policy_status/0 invalid")

	heartbeat := requireStatus(t, "unknown heartbeat status", client.raw(t, http.MethodPost, "/api/v1/agents/"+plain+"/heartbeat", "", app, map[string]any{"status": "asleep"}), http.StatusBadRequest)
	requireFields(t, "unknown heartbeat status", heartbeat, "/status invalid_format")

	renamed := requireStatus(t, "alias", client.raw(t, http.MethodPatch, "/api/v1/agents/"+plain, token, nil, map[string]any{"expected_revision": 1, "alias": "Primary"}), http.StatusOK)
	if renamed["display_name"] != "Primary" {
		t.Fatalf("alias: %#v", renamed)
	}
	deleted := requireStatus(t, "batch delete", client.raw(t, http.MethodPost, "/api/v1/agents/batch-delete", token, nil, map[string]any{"ids": []string{plain}}), http.StatusOK)
	if ids := deleted["ids"].([]any); len(ids) != 1 || ids[0] != plain {
		t.Fatalf("batch delete: %#v", deleted)
	}
	if rec := client.raw(t, http.MethodDelete, "/api/v1/agents/"+plain, token, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("deleting a deleted agent: %d", rec.Code)
	}
	if rec := client.raw(t, http.MethodDelete, "/api/v1/agents/"+client.registerAgent(t, app, "env_default", "to-delete"), token, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete agent: %d %s", rec.Code, rec.Body.String())
	}
}

// failingPullStore answers every pull with err.
type failingPullStore struct {
	control.Store
	err error
}

func (s failingPullStore) GetAgentPolicy(context.Context, string) (control.AgentPolicy, error) {
	return control.AgentPolicy{}, s.err
}

// A pull answers with a document, an explicit empty one, agent_not_found, or a
// failure. Whatever else the store reports, stored assignments that do not
// resolve, a placement that does not hold, or a bare not-found from somewhere
// inside the resolution, is a 503 the daemon retries on, never the 404
// the daemon reads as the policy having been withdrawn.
func TestAgentPolicyPullFailsInsteadOfWithdrawing(t *testing.T) {
	for name, storeErr := range map[string]error{
		"inconsistent assignments": control.ErrInconsistentAssignment,
		"inconsistent placement":   control.ErrInconsistentPlacement,
		"a bare not-found":         fmt.Errorf("resolve configuration: %w", control.ErrNotFound),
	} {
		t.Run(name, func(t *testing.T) {
			store := failingPullStore{testStore(t, nil), storeErr}
			client := newTestClientWithServer(t, NewServer(store, discardLogger()))
			agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "broken-1")
			rec := client.raw(t, http.MethodGet, "/api/v1/agents/"+agentID+"/policy", "", defaultAppHeaders(), nil)
			body := decodeBody(t, rec)
			if rec.Code != http.StatusServiceUnavailable || body["error"] != "unavailable" {
				t.Fatalf("expected 503 unavailable, got %d: %s", rec.Code, rec.Body.String())
			}
			if message, _ := body["message"].(string); strings.Contains(message, agentID) || strings.Contains(message, "env_default") {
				t.Fatalf("the message names stored ids: %q", message)
			}
		})
	}
}

// An agent the store does not know is the one 404 a pull answers with, and it
// carries agent_not_found, which makes the daemon register again.
func TestAgentPolicyPullOfAnUnknownAgentIsAgentNotFound(t *testing.T) {
	client := newTestClient(t)
	rec := client.raw(t, http.MethodGet, "/api/v1/agents/agt_missing/policy", "", defaultAppHeaders(), nil)
	if rec.Code != http.StatusNotFound || decodeBody(t, rec)["error"] != "agent_not_found" {
		t.Fatalf("expected 404 agent_not_found, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRuleTestNamesExactlyOneEvent(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	event := map[string]any{"type": "attack", "hook": "command", "message": "exec /bin/sh"}
	matched := requireStatus(t, "hand-written event", client.raw(t, http.MethodPost, "/api/v1/policies/test", token, nil, map[string]any{"rule": logRuleBody, "event": event}), http.StatusOK)
	wantChecks := []any{
		map[string]any{"path": "/hook", "expected": "command", "actual": "command", "matched": true},
		map[string]any{"path": "/expression", "expected": `message contains "exec"`, "actual": "exec /bin/sh", "matched": true},
	}
	if matched["matched"] != true || !reflect.DeepEqual(matched["checks"], wantChecks) {
		t.Fatalf("rule test: %#v", matched)
	}
	both := requireStatus(t, "both", client.raw(t, http.MethodPost, "/api/v1/policies/test", token, nil, map[string]any{"rule": logRuleBody, "event": event, "event_id": "evt_x"}), http.StatusBadRequest)
	requireFields(t, "both", both, " invalid")
	badRule := map[string]any{"name": "Bad", "hook": "nope", "action": "log", "expression": "x"}
	invalid := requireStatus(t, "bad rule", client.raw(t, http.MethodPost, "/api/v1/policies/test", token, nil, map[string]any{"rule": badRule, "event": event}), http.StatusBadRequest)
	requireFields(t, "bad rule", invalid, "/rule/hook invalid_format")
}

// A value is held to the contract as the caller sent it: padding neither
// shortens an overlong value nor turns a refused name into another one.
func TestFieldsAreCheckedAsSubmitted(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "raw-1")
	padded := func(n int) string { return " " + strings.Repeat("a", n) + " " }

	for label, tc := range map[string]struct {
		method, path string
		body         map[string]any
		want         string
	}{
		"padded policy name":  {http.MethodPost, "/api/v1/policies", map[string]any{"name": " Padded", "rules": []any{logRuleBody}}, "/name invalid_format"},
		"policy name newline": {http.MethodPost, "/api/v1/policies", map[string]any{"name": "Two\nlines", "rules": []any{logRuleBody}}, "/name invalid_format"},
		"overlong description": {http.MethodPost, "/api/v1/policies", map[string]any{"name": "Long description", "description": padded(499), "rules": []any{logRuleBody}},
			"/description too_long"},
		"overlong note":  {http.MethodPost, "/api/v1/policies", map[string]any{"name": "Long note", "note": padded(199), "rules": []any{logRuleBody}}, "/note too_long"},
		"overlong alias": {http.MethodPatch, "/api/v1/agents/" + agentID, map[string]any{"expected_revision": 1, "alias": padded(79)}, "/alias too_long"},
	} {
		requireFields(t, label, requireStatus(t, label, client.raw(t, tc.method, tc.path, token, nil, tc.body), http.StatusBadRequest), tc.want)
	}
	requireFields(t, "overlong query", requireStatus(t, "overlong query", client.raw(t, http.MethodGet, "/api/v1/agents?q="+url.QueryEscape(padded(199)), token, nil, nil), http.StatusBadRequest), "/q too_long")

	policyID := client.createPolicy(t, "Raw", []control.Rule{{Name: "Log", Hook: "command", Action: "log", Expression: "x"}})
	client.assign(t, installationScope, policyID, 1)
	unassign := map[string]any{"scope": map[string]any{"kind": "installation"}, "action": "unassign", "version": 1, "expected_revision": 1}
	requireFields(t, "unassign naming a version", requireStatus(t, "unassign", client.raw(t, http.MethodPost, "/api/v1/policy-assignments", token, nil, unassign), http.StatusBadRequest), "/version not_allowed")

	event := func(members map[string]any) map[string]any {
		return map[string]any{"rule": logRuleBody, "event": members}
	}
	for label, tc := range map[string]struct {
		event map[string]any
		want  string
	}{
		"unknown event type": {map[string]any{"type": "other", "hook": "command"}, "/event/type invalid"},
		"empty hook":         {map[string]any{"type": "attack", "hook": ""}, "/event/hook too_short"},
	} {
		requireFields(t, label, requireStatus(t, label, client.raw(t, http.MethodPost, "/api/v1/policies/test", token, nil, event(tc.event)), http.StatusBadRequest), tc.want)
	}

	heartbeat := requireStatus(t, "unknown status", client.raw(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", "", defaultAppHeaders(), map[string]any{"status": " asleep "}), http.StatusBadRequest)
	requireFields(t, "unknown status", heartbeat, "/status invalid_format")
	requireStatus(t, "padded status", client.raw(t, http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", "", defaultAppHeaders(), map[string]any{"status": " Degraded "}), http.StatusOK)
	agent := requireStatus(t, "agent", client.raw(t, http.MethodGet, "/api/v1/agents/"+agentID, token, nil, nil), http.StatusOK)
	if agent["reported_status"] != " Degraded " || agent["status"] != "online" {
		t.Fatalf("reported_status is the report as sent and the derived status ignores its padding: %#v", agent)
	}
}
