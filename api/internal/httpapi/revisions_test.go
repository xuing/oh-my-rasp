package httpapi

import (
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// editable is a resource the console edits: how to make one, read it as a
// caller, and edit it (the n-th edit asks for a change of its own).
type editable struct {
	name    string
	prepare func(t *testing.T, c *testClient) (get func(token string) map[string]any, method string, path string, edit func(n int) map[string]any)
}

var editables = []editable{
	{"user", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		user, _ := c.createUser(t, "edited@example.test", []control.Role{control.RoleViewer}, tenancy.All())
		return func(token string) map[string]any {
				return c.request(t, http.MethodGet, "/api/v1/users/"+user.ID, token, nil)
			}, http.MethodPatch, "/api/v1/users/" + user.ID,
			func(n int) map[string]any { return map[string]any{"name": fmt.Sprintf("Edit %d", n)} }
	}},
	{"user password reset", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		user, _ := c.createUser(t, "reset@example.test", []control.Role{control.RoleViewer}, tenancy.All())
		return func(token string) map[string]any {
				return c.request(t, http.MethodGet, "/api/v1/users/"+user.ID, token, nil)
			}, http.MethodPut, "/api/v1/users/" + user.ID + "/password",
			func(n int) map[string]any { return map[string]any{"password": fmt.Sprintf("password-number-%d", n)} }
	}},
	{"application", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		app, _ := c.createApplication(t, "Edited API")
		path := "/api/v1/applications/" + app.ID
		return func(token string) map[string]any { return c.get(t, path, token) }, http.MethodPatch, path,
			func(n int) map[string]any { return map[string]any{"description": fmt.Sprintf("edit %d", n)} }
	}},
	{"environment", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		app, envID := c.createApplication(t, "Environments API")
		get := func(token string) map[string]any {
			return arrayValue(t, c.get(t, "/api/v1/applications/"+app.ID, token), "environments")[0].(map[string]any)
		}
		return get, http.MethodPatch, "/api/v1/applications/" + app.ID + "/environments/" + envID,
			func(n int) map[string]any { return map[string]any{"name": fmt.Sprintf("edit-%d", n)} }
	}},
	{"agent", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		path := "/api/v1/agents/" + c.registerAgent(t, defaultAppHeaders(), "env_default", "edited-1")
		return func(token string) map[string]any { return c.get(t, path, token) }, http.MethodPatch, path,
			func(n int) map[string]any { return map[string]any{"alias": fmt.Sprintf("edit %d", n)} }
	}},
	{"policy", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		path := "/api/v1/policies/" + c.createPolicy(t, "Edited policy", []control.Rule{{Name: "Log exec", Hook: "command", Action: "log", Expression: "message contains exec"}})
		return func(token string) map[string]any { return c.get(t, path, token) }, http.MethodPatch, path,
			func(n int) map[string]any { return map[string]any{"description": fmt.Sprintf("edit %d", n)} }
	}},
	{"alert rule", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		path := "/api/v1/alert-rules/" + c.createAlertRule(t, control.AlertRule{Name: "Edited rule", EventType: "attack", Severity: "high", Target: "https://hooks.example.test/edited"})
		return func(token string) map[string]any { return c.get(t, path, token) }, http.MethodPatch, path,
			func(n int) map[string]any { return map[string]any{"description": fmt.Sprintf("edit %d", n)} }
	}},
	{"system settings", func(t *testing.T, c *testClient) (func(string) map[string]any, string, string, func(int) map[string]any) {
		const path = "/api/v1/system-settings"
		return func(token string) map[string]any { return c.get(t, path, token) }, http.MethodPatch, path,
			func(n int) map[string]any { return map[string]any{"agent_minimum_version": fmt.Sprintf("1.%d.0", n)} }
	}},
}

// Two administrators load the same resource. The first one's edit lands; the
// second one's, prepared against what they loaded, is refused with the
// resource as it is now, and the first one's change stays.
func TestAStaleEditIsRefusedWithTheResourceAsItIsNow(t *testing.T) {
	for _, kind := range editables {
		t.Run(kind.name, func(t *testing.T) {
			client := newTestClient(t)
			first := client.login(t)
			_, second := client.createUser(t, "second-admin@example.test", []control.Role{control.RoleAdmin}, tenancy.All())
			get, method, path, edit := kind.prepare(t, client)
			loaded := get(first)
			revision := loaded["revision"].(float64)
			if again := get(second); again["revision"] != revision {
				t.Fatalf("both administrators load revision %v, got %v", revision, again["revision"])
			}

			body := edit(1)
			body["expected_revision"] = revision
			landed := requireStatus(t, "first edit", client.raw(t, method, path, first, nil, body), http.StatusOK)
			if landed["revision"] != revision+1 {
				t.Fatalf("an edit advances the revision from %v by one, got %v", revision, landed["revision"])
			}

			body = edit(2)
			body["expected_revision"] = revision
			refused := requireStatus(t, "stale edit", client.raw(t, method, path, second, nil, body), http.StatusConflict)
			requireFields(t, "stale edit", refused, "/expected_revision conflict")
			now := get(second)
			if !reflect.DeepEqual(refused["current"], now) {
				t.Fatalf("current must be what a GET answers now:\n current %v\n GET     %v", refused["current"], now)
			}
			if !reflect.DeepEqual(now, landed) {
				t.Fatalf("the first edit must stay as it landed:\n landed %v\n now    %v", landed, now)
			}
		})
	}
}

// What the console does not edit advances no revision: a sign-in moves no
// user's, a heartbeat or a report no agent's.
func TestTelemetryAdvancesNoRevision(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	user, _ := client.createUser(t, "telemetry@example.test", []control.Role{control.RoleViewer}, tenancy.All())
	before := client.request(t, http.MethodGet, "/api/v1/users/"+user.ID, token, nil)
	client.loginAs(t, user.Email)
	if after := client.request(t, http.MethodGet, "/api/v1/users/"+user.ID, token, nil); after["revision"] != before["revision"] {
		t.Fatalf("a sign-in leaves the user at revision %v, got %v", before["revision"], after["revision"])
	}

	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "telemetry-1")
	path := "/api/v1/agents/" + agentID
	revision := client.get(t, path, token)["revision"]
	client.requestWithHeaders(t, http.MethodPost, path+"/heartbeat", defaultAppHeaders(), map[string]any{"status": "online"})
	client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/attack", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": agentID,
		"hook": "sql", "algorithm": "sql_userinput", "severity": "high", "message": "probe",
	})
	if after := client.get(t, path, token)["revision"]; after != revision {
		t.Fatalf("a heartbeat and a report leave the agent at revision %v, got %v", revision, after)
	}
}

// A version is drafted on the latest version its editor started from. Once
// someone else adds one, the draft is refused with the policy as it is now;
// the editor who rebases the same draft on the new latest version is heard,
// whatever it was derived from. Rules that some version already holds still
// answer that version.
func TestAPolicyVersionIsDraftedOnTheLatestVersion(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	path := "/api/v1/policies/" + client.createPolicy(t, "Drafted policy", []control.Rule{{Name: "Log exec", Hook: "command", Action: "log", Expression: "message contains exec"}})
	rule := func(name string) []any {
		return []any{map[string]any{"name": name, "hook": "command", "action": "block", "expression": "message contains exec"}}
	}
	draft := map[string]any{"based_on_latest": 1, "rules": rule("Draft")}

	requireStatus(t, "someone else's version", client.raw(t, http.MethodPost, path+"/versions", token, nil, map[string]any{"based_on_latest": 1, "rules": rule("Other")}), http.StatusCreated)
	refused := requireStatus(t, "stale draft", client.raw(t, http.MethodPost, path+"/versions", token, nil, draft), http.StatusConflict)
	requireFields(t, "stale draft", refused, "/based_on_latest conflict")
	if now := client.get(t, path, token); !reflect.DeepEqual(refused["current"], now) || now["latest_version"] != float64(2) {
		t.Fatalf("current must be the policy at version 2 as a GET answers it:\n current %v\n GET     %v", refused["current"], now)
	}
	restore := requireStatus(t, "stale restore", client.raw(t, http.MethodPost, path+"/restore-default", token, nil, map[string]any{"based_on_latest": 1}), http.StatusConflict)
	requireFields(t, "stale restore", restore, "/based_on_latest conflict")

	draft["based_on_latest"] = 2
	rebased := requireStatus(t, "rebased draft", client.raw(t, http.MethodPost, path+"/versions", token, nil, draft), http.StatusCreated)
	if rebased["version"] != float64(3) {
		t.Fatalf("the rebased draft is version 3, got %v", rebased)
	}
	draft["based_on_latest"] = 3
	same := requireStatus(t, "same rules", client.raw(t, http.MethodPost, path+"/versions", token, nil, draft), http.StatusOK)
	if same["version"] != float64(3) {
		t.Fatalf("rules version 3 holds answer version 3, got %v", same)
	}
}

// Every change records its author the same way, wherever the record lives:
// the event a user recycled, the settings they saved, and the audit entries
// of both name the same id, email and name.
func TestOneAuthorIsRecordedTheSameWayEverywhere(t *testing.T) {
	client := newTestClient(t)
	admin := client.login(t)
	author, token := client.createUser(t, "author@example.test", []control.Role{control.RoleAdmin}, tenancy.All())
	want := map[string]any{"kind": "user", "id": author.ID, "email": author.Email, "name": author.Name}

	eventID := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "recycled"})
	requireStatus(t, "recycle", client.raw(t, http.MethodPost, "/api/v1/events/recycle-bin/delete", token, nil, map[string]any{"ids": []string{eventID}}), http.StatusOK)
	settingsPath := "/api/v1/applications/app_default/settings"
	revision := client.get(t, settingsPath, token)["revision"]
	saved := client.request(t, http.MethodPatch, settingsPath, token, map[string]any{"expected_revision": revision, "hardening": map[string]any{"mode": "monitor"}})

	recorded := map[string]any{
		"the event's deleted_by":    client.get(t, "/api/v1/events/"+eventID, admin)["deleted_by"],
		"the settings' updated_by":  saved["updated_by"],
		"the recycle's audit entry": client.auditActor(t, admin, "event.recycle.delete"),
		"the settings' audit entry": client.auditActor(t, admin, "settings.update"),
	}
	for where, actor := range recorded {
		if !reflect.DeepEqual(actor, want) {
			t.Errorf("%s: %v, want %v", where, actor, want)
		}
	}
}

func (c *testClient) auditActor(t *testing.T, token string, action string) any {
	t.Helper()
	items := arrayValue(t, c.get(t, "/api/v1/audit-logs?action="+action, token), "items")
	if len(items) != 1 {
		t.Fatalf("expected one %s entry, got %v", action, items)
	}
	return items[0].(map[string]any)["actor"]
}
