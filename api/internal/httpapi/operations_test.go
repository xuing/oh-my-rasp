package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func TestEveryStrictOperationHasARegistryEntry(t *testing.T) {
	iface := reflect.TypeFor[generated.StrictServerInterface]()
	served := map[string]bool{}
	for i := range iface.NumMethod() {
		method := iface.Method(i)
		served[method.Name] = true
		op, ok := operations[method.Name]
		if !ok {
			t.Errorf("%s has no registry entry", method.Name)
			continue
		}
		if op.principal != principalUser {
			continue
		}
		if !slices.Contains(permissions, op.permission) {
			t.Errorf("%s needs %q, which is not in the permission matrix", method.Name, op.permission)
		}
		if op.scope.name == "" || op.scope.check == nil {
			t.Errorf("%s has no scope rule", method.Name)
		}
		if request := method.Type.In(1); op.scope.request != nil && op.scope.request != request {
			t.Errorf("%s: its scope rule reads %v, but the operation receives %v", method.Name, op.scope.request, request)
		}
	}
	for name := range operations {
		if !served[name] {
			t.Errorf("registry entry %s names no strict operation", name)
		}
	}
}

func TestPermissionsAreTheContractCapabilities(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, value := range doc.Components.Schemas["Capability"].Value.Enum {
		declared = append(declared, value.(string))
	}
	var matrix []string
	for _, p := range permissions {
		matrix = append(matrix, string(p))
		if _, ok := permissionMatrix[p]; !ok {
			t.Errorf("%s has no roles in the matrix", p)
		}
	}
	slices.Sort(declared)
	slices.Sort(matrix)
	if !slices.Equal(declared, matrix) {
		t.Fatalf("the Capability enum lists %v, the permission matrix %v", declared, matrix)
	}
}

func TestMeReportsTheCallersAccessAndCapabilities(t *testing.T) {
	client := newTestClient(t)
	admin := client.request(t, http.MethodGet, "/api/v1/me", client.login(t), nil)
	_, viewerToken := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, []string{"app_default"})
	viewer := client.request(t, http.MethodGet, "/api/v1/me", viewerToken, nil)

	adminCapabilities := arrayValue(t, admin, "capabilities")
	if len(adminCapabilities) != len(permissions) {
		t.Fatalf("expected an administrator to hold every capability, got %v", adminCapabilities)
	}
	viewerCapabilities := arrayValue(t, viewer, "capabilities")
	if !slices.Contains(viewerCapabilities, any("events:read")) || slices.Contains(viewerCapabilities, any("events:manage")) || slices.Contains(viewerCapabilities, any("system:manage")) {
		t.Fatalf("expected a viewer to read but not manage, got %v", viewerCapabilities)
	}
	if access := objectValue(t, objectValue(t, admin, "user"), "access"); access["mode"] != "all" || len(arrayValue(t, access, "application_ids")) != 0 {
		t.Fatalf("expected the administrator to see every application, got %#v", access)
	}
	if access := objectValue(t, objectValue(t, viewer, "user"), "access"); access["mode"] != "selected" || !reflect.DeepEqual(arrayValue(t, access, "application_ids"), []any{"app_default"}) {
		t.Fatalf("expected the viewer to see app_default only, got %#v", access)
	}
}

func TestPrincipalsCannotUseEachOthersOperations(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)

	// Agent credentials authenticate as an agent even beside a session token.
	for _, headers := range []map[string]string{
		defaultAppHeaders(),
		{"X-OhMyRasp-App-ID": "app_default", "X-OhMyRasp-App-Secret": "dev-app-secret", "Authorization": "Bearer " + token},
	} {
		rec := client.raw(t, http.MethodGet, "/api/v1/me", "", headers, nil)
		assertErrorBody(t, rec, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
	}

	// A session never reaches an agent operation: over HTTP it lacks the
	// required application headers, and the registry refuses it regardless.
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	reached := false
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		reached = true
		return nil, nil
	}
	admin := control.User{ID: testAdminID, Roles: []control.Role{control.RoleAdmin}}
	for _, name := range []string{"RegisterAgent", "HeartbeatAgent", "GetAgentPolicy", "IngestEventBatch", "IngestDependency"} {
		request := httptest.NewRequest(http.MethodPost, "/", nil)
		_, err := server.authorize(next, name)(withUser(t.Context(), admin), httptest.NewRecorder(), request, nil)
		if !errors.Is(err, control.ErrForbidden) || reached {
			t.Fatalf("%s: expected a user to be refused before the handler, got %v (reached=%v)", name, err, reached)
		}
	}
	if rec := client.raw(t, http.MethodGet, "/api/v1/agents/agt_any/policy", token, nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected a session without application headers to be refused, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestAuthenticationRunsBeforeParameterBinding(t *testing.T) {
	client := newTestClient(t)
	anonymous := client.raw(t, http.MethodGet, "/api/v1/agents?limit=abc", "", nil, nil)
	assertErrorBody(t, anonymous, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})

	authenticated := client.raw(t, http.MethodGet, "/api/v1/agents?limit=abc", client.login(t), nil, nil)
	assertErrorBody(t, authenticated, http.StatusBadRequest, map[string]any{
		"error":   "invalid_request",
		"message": "limit must be an integer.",
		"fields":  []any{map[string]any{"path": "/limit", "code": "invalid_type", "message": "must be an integer"}},
	})
}

func TestParameterBindingErrorsNameTheParameter(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	field := func(name string, code string, message string) map[string]any {
		return map[string]any{
			"error":   "invalid_request",
			"message": name + " " + message + ".",
			"fields":  []any{map[string]any{"path": "/" + name, "code": code, "message": message}},
		}
	}
	for _, tc := range []struct {
		path    string
		headers map[string]string
		want    map[string]any
	}{
		{"/api/v1/agents?ignored=maybe", nil, field("ignored", "invalid_type", "must be true or false")},
		{"/api/v1/agents?offset=1.5", nil, field("offset", "invalid_type", "must be an integer")},
		{"/api/v1/events?from=yesterday", nil, field("from", "invalid_format", "must be an RFC 3339 date-time")},
		{"/api/v1/agents/agt_any/policy", map[string]string{"X-OhMyRasp-App-Secret": "dev-app-secret"}, field("X-OhMyRasp-App-ID", "required", "is required")},
	} {
		headers := map[string]string{"Authorization": "Bearer " + token}
		for key, value := range tc.headers {
			headers[key] = value
		}
		assertErrorBody(t, client.raw(t, http.MethodGet, tc.path, "", headers, nil), http.StatusBadRequest, tc.want)
	}
}

func TestDeclaredOperationsWithoutAHandlerAnswerNotImplemented(t *testing.T) {
	client := newTestClient(t)
	rec := client.raw(t, http.MethodGet, "/api/v1/applications", client.login(t), nil, nil)
	assertErrorBody(t, rec, http.StatusNotImplemented, map[string]any{"error": "not_implemented", "message": "This operation is not available on this server yet."})
}

// scopeFixture holds a second application with one resource of every kind,
// and an app-scoped security engineer who may change everything in
// app_default and nothing in the second application.
type scopeFixture struct {
	client *testClient
	user   control.User
	token  string

	app, env, agent, event, policy, rule string
	ownAgent, ownEvent, ownPolicy        string
	orgPolicy, orgRule                   string
}

func newScopeFixture(t *testing.T) scopeFixture {
	t.Helper()
	ctx := t.Context()
	client := newTestClient(t)
	store := client.store
	f := scopeFixture{client: client}
	app, envID := client.createApplication(t, "Private reports")
	f.app, f.env = app.ID, envID
	f.user, f.token = client.createUser(t, "scoped@example.test", []control.Role{control.RoleSecurityEngineer}, []string{"app_default"})

	for _, target := range []struct {
		appID, secret, envID string
		agent, event         *string
	}{
		{app.ID, app.Secret, envID, &f.agent, &f.event},
		{"app_default", "dev-app-secret", "env_default", &f.ownAgent, &f.ownEvent},
	} {
		agent, err := store.RegisterAgent(ctx, target.appID, target.secret, control.Agent{EnvironmentID: target.envID, Hostname: "reports-1"})
		if err != nil {
			t.Fatal(err)
		}
		event, err := store.IngestEvent(ctx, control.SecurityEvent{ApplicationID: target.appID, EnvironmentID: target.envID, AgentID: agent.ID, Type: "attack", Hook: "sql", Severity: "high", Message: "probe"})
		if err != nil {
			t.Fatal(err)
		}
		*target.agent, *target.event = agent.ID, event.ID
	}
	for _, target := range []struct {
		appID string
		id    *string
	}{{app.ID, &f.policy}, {"app_default", &f.ownPolicy}, {"", &f.orgPolicy}} {
		policy, err := store.CreatePolicy(ctx, testAdminID, control.PolicySet{ApplicationID: target.appID, Name: "Policy " + target.appID})
		if err != nil {
			t.Fatal(err)
		}
		*target.id = policy.ID
	}
	f.rule = client.createAlertRule(t, control.AlertRule{ApplicationID: app.ID, Name: "Private alert", EventType: "attack", Severity: "high", Target: "https://hooks.example.test/a"})
	f.orgRule = client.createAlertRule(t, control.AlertRule{Name: "Organization alert", EventType: "attack", Severity: "high", Target: "https://hooks.example.test/b"})
	return f
}

func (f scopeFixture) deniedWrites(t *testing.T, operation string) int {
	t.Helper()
	logs, err := f.client.store.ListAuditLogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range logs {
		if entry.ActorID == f.user.ID && entry.Action == "access.denied" && entry.Resource == operation {
			count++
		}
	}
	return count
}

const (
	inScope = iota
	hiddenRead
	refusedWrite
)

// Each resolver kind hides another application's resource from a read with
// 404 and refuses a write with 403 and an access.denied audit entry. In
// scope, the request passes authorization and reaches the operation, which
// answers 501 until its slice lands.
func TestAppScopedUsersReachOnlyTheirApplications(t *testing.T) {
	f := newScopeFixture(t)
	for _, tc := range []struct {
		name      string
		operation string
		method    string
		path      string
		body      any
		want      int
	}{
		{"application path read", "GetApplication", http.MethodGet, "/api/v1/applications/" + f.app, nil, hiddenRead},
		{"application path write", "UpdateApplication", http.MethodPatch, "/api/v1/applications/" + f.app, map[string]any{}, refusedWrite},
		{"own application", "GetApplication", http.MethodGet, "/api/v1/applications/app_default", nil, inScope},
		{"application body write", "CreateAlertRule", http.MethodPost, "/api/v1/alert-rules", map[string]any{"application_id": f.app}, refusedWrite},
		{"organization policy create", "CreatePolicy", http.MethodPost, "/api/v1/policies", map[string]any{"name": "Global"}, refusedWrite},
		{"own application policy create", "CreatePolicy", http.MethodPost, "/api/v1/policies", map[string]any{"name": "Mine", "application_id": "app_default"}, inScope},
		{"application filter read", "ListAlertRules", http.MethodGet, "/api/v1/alert-rules?application_id=" + f.app, nil, hiddenRead},
		{"unfiltered list", "ListAlertRules", http.MethodGet, "/api/v1/alert-rules", nil, inScope},
		{"environment filter read", "ListEvents", http.MethodGet, "/api/v1/events?application_id=" + f.app + "&environment_id=" + f.env, nil, hiddenRead},
		{"own environment filter", "ListEvents", http.MethodGet, "/api/v1/events?application_id=app_default&environment_id=env_default", nil, inScope},
		{"environment path read", "GetEnvironmentSettings", http.MethodGet, "/api/v1/applications/" + f.app + "/environments/" + f.env + "/settings", nil, hiddenRead},
		{"environment path write", "UpdateEnvironmentSettings", http.MethodPatch, "/api/v1/applications/" + f.app + "/environments/" + f.env + "/settings", map[string]any{}, refusedWrite},
		{"own environment path", "GetEnvironmentSettings", http.MethodGet, "/api/v1/applications/app_default/environments/env_default/settings", nil, inScope},
		{"agent read", "GetAgent", http.MethodGet, "/api/v1/agents/" + f.agent, nil, hiddenRead},
		{"agent write", "UpdateAgent", http.MethodPatch, "/api/v1/agents/" + f.agent, map[string]any{}, refusedWrite},
		{"own agent", "DeleteAgent", http.MethodDelete, "/api/v1/agents/" + f.ownAgent, nil, inScope},
		{"event read", "GetEvent", http.MethodGet, "/api/v1/events/" + f.event, nil, hiddenRead},
		{"event export reads", "ExportEventCase", http.MethodPost, "/api/v1/events/" + f.event + "/export-case", map[string]any{"kind": "benign"}, hiddenRead},
		{"rule test against an event reads", "TestPolicyRule", http.MethodPost, "/api/v1/policies/test", map[string]any{"event_id": f.event}, hiddenRead},
		{"own event", "GetEvent", http.MethodGet, "/api/v1/events/" + f.ownEvent, nil, inScope},
		{"policy read", "GetPolicy", http.MethodGet, "/api/v1/policies/" + f.policy, nil, hiddenRead},
		{"policy write", "UpdatePolicy", http.MethodPatch, "/api/v1/policies/" + f.policy, map[string]any{}, refusedWrite},
		{"organization policy read", "GetPolicy", http.MethodGet, "/api/v1/policies/" + f.orgPolicy, nil, inScope},
		{"organization policy write", "CreatePolicyVersion", http.MethodPost, "/api/v1/policies/" + f.orgPolicy + "/versions", map[string]any{}, refusedWrite},
		{"own policy write", "UpdatePolicy", http.MethodPatch, "/api/v1/policies/" + f.ownPolicy, map[string]any{}, inScope},
		{"alert rule read", "GetAlertRule", http.MethodGet, "/api/v1/alert-rules/" + f.rule, nil, hiddenRead},
		{"alert rule write", "DeleteAlertRule", http.MethodDelete, "/api/v1/alert-rules/" + f.rule, nil, refusedWrite},
		{"organization alert rule read", "GetAlertRule", http.MethodGet, "/api/v1/alert-rules/" + f.orgRule, nil, hiddenRead},
		{"organization write", "CreateApplication", http.MethodPost, "/api/v1/applications", map[string]any{"name": "Another"}, refusedWrite},
		{"assignment to another application", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "scope": map[string]any{"kind": "application", "application_id": f.app}}, refusedWrite},
		{"assignment to the organization", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "scope": map[string]any{"kind": "organization"}}, refusedWrite},
		{"assignment preview reads", "PreviewPolicyAssignment", http.MethodPost, "/api/v1/policy-assignments/preview", map[string]any{"scope": map[string]any{"kind": "environment", "application_id": f.app, "environment_id": f.env}}, hiddenRead},
		{"own assignment", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "scope": map[string]any{"kind": "environment", "application_id": "app_default", "environment_id": "env_default"}}, inScope},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.deniedWrites(t, tc.operation)
			rec := f.client.raw(t, tc.method, tc.path, f.token, nil, tc.body)
			switch tc.want {
			case inScope:
				if rec.Code != http.StatusNotImplemented {
					t.Fatalf("expected the request to pass authorization, got %d: %s", rec.Code, rec.Body.String())
				}
			case hiddenRead:
				assertErrorBody(t, rec, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
			case refusedWrite:
				assertErrorBody(t, rec, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
			}
			wantDenied := 0
			if tc.want == refusedWrite {
				wantDenied = 1
			}
			if denied := f.deniedWrites(t, tc.operation) - before; denied != wantDenied {
				t.Fatalf("expected %d access.denied entries for %s, got %d", wantDenied, tc.operation, denied)
			}
		})
	}
}

// A batch naming one resource outside the caller's applications is refused
// as a whole; the same batch within scope passes.
func TestBatchesAreAuthorizedAsAWhole(t *testing.T) {
	f := newScopeFixture(t)
	for _, tc := range []struct {
		operation, path string
		own, other      string
	}{
		{"DeleteEvents", "/api/v1/events/recycle-bin/delete", f.ownEvent, f.event},
		{"PurgeEvents", "/api/v1/events/recycle-bin/purge", f.ownEvent, f.event},
		{"DeleteAgents", "/api/v1/agents/batch-delete", f.ownAgent, f.agent},
	} {
		mixed := f.client.raw(t, http.MethodPost, tc.path, f.token, nil, map[string]any{"ids": []string{tc.own, tc.other}})
		assertErrorBody(t, mixed, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
		if f.deniedWrites(t, tc.operation) != 1 {
			t.Fatalf("%s: expected the refused batch to be audited once", tc.operation)
		}
		missing := f.client.raw(t, http.MethodPost, tc.path, f.token, nil, map[string]any{"ids": []string{tc.own, "missing_id"}})
		if missing.Code != http.StatusForbidden {
			t.Fatalf("%s: expected a batch naming a missing id to be refused, got %d: %s", tc.operation, missing.Code, missing.Body.String())
		}
		if own := f.client.raw(t, http.MethodPost, tc.path, f.token, nil, map[string]any{"ids": []string{tc.own}}); own.Code != http.StatusNotImplemented {
			t.Fatalf("%s: expected an in-scope batch to pass authorization, got %d: %s", tc.operation, own.Code, own.Body.String())
		}
	}
	events, err := f.client.store.ListEvents(t.Context(), control.SecurityEventQuery{})
	if err != nil || len(events) != 2 {
		t.Fatalf("a refused batch changed events: %v %v", events, err)
	}
}

func TestEnvironmentReferencesNeedTheirApplication(t *testing.T) {
	f := newScopeFixture(t)
	required := f.client.raw(t, http.MethodGet, "/api/v1/events?environment_id=env_default", f.token, nil, nil)
	assertErrorBody(t, required, http.StatusBadRequest, map[string]any{
		"error":   "invalid_request",
		"message": "application_id is required with environment_id.",
		"fields":  []any{map[string]any{"path": "/application_id", "code": "required", "message": "is required with environment_id"}},
	})
	foreign := f.client.raw(t, http.MethodGet, "/api/v1/events?application_id=app_default&environment_id="+f.env, f.token, nil, nil)
	assertErrorBody(t, foreign, http.StatusBadRequest, map[string]any{
		"error":   "invalid_request",
		"message": "environment_id does not name an environment of this application.",
		"fields":  []any{map[string]any{"path": "/environment_id", "code": "not_found", "message": "does not name an environment of this application"}},
	})
	// At an application's path, an environment of another application does
	// not exist, for administrators too.
	misplaced := f.client.raw(t, http.MethodGet, "/api/v1/applications/app_default/environments/"+f.env+"/settings", f.client.login(t), nil, nil)
	assertErrorBody(t, misplaced, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	unnamed := f.client.raw(t, http.MethodPost, "/api/v1/policy-assignments", f.token, nil, map[string]any{"action": "assign", "expected_revision": 0, "scope": map[string]any{"kind": "environment", "application_id": "app_default"}})
	assertErrorBody(t, unnamed, http.StatusBadRequest, map[string]any{
		"error":   "invalid_request",
		"message": "scope.environment_id is required.",
		"fields":  []any{map[string]any{"path": "/scope/environment_id", "code": "required", "message": "is required"}},
	})
}

func TestOnlyAdministratorsChangeOtherUsers(t *testing.T) {
	f := newScopeFixture(t)
	refused := f.client.raw(t, http.MethodPatch, "/api/v1/users/"+testAdminID, f.token, nil, map[string]any{})
	assertErrorBody(t, refused, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
	if allowed := f.client.raw(t, http.MethodPatch, "/api/v1/users/"+f.user.ID, f.client.login(t), nil, map[string]any{}); allowed.Code != http.StatusNotImplemented {
		t.Fatalf("expected an administrator to pass authorization, got %d: %s", allowed.Code, allowed.Body.String())
	}
}

// Grants are read on every request, so a changed application list applies to
// the session the user already holds.
func TestChangedGrantsApplyToTheNextRequest(t *testing.T) {
	f := newScopeFixture(t)
	path := "/api/v1/applications/" + f.app
	if rec := f.client.raw(t, http.MethodGet, path, f.token, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected the second application to be hidden, got %d", rec.Code)
	}
	if _, err := f.client.store.UpdateUser(t.Context(), testAdminID, f.user.ID, control.User{Name: f.user.Name, Roles: f.user.Roles, AllowedApplicationIDs: []string{f.app}}); err != nil {
		t.Fatal(err)
	}
	if rec := f.client.raw(t, http.MethodGet, path, f.token, nil, nil); rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected the new grant to apply, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := f.client.raw(t, http.MethodGet, "/api/v1/applications/app_default", f.token, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected the withdrawn grant to apply, got %d: %s", rec.Code, rec.Body.String())
	}
}
