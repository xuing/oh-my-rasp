package postgres

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/httpapi"
)

// Text Postgres cannot hold (NUL, bytes that are not UTF-8) never reaches a
// store: in a path it names nothing, in a query or a body it is a field
// error. Both stores answer alike, so the memory store runs the same cases.
func TestTextNoStoreCanHoldNeverReachesTheStore(t *testing.T) {
	postgresStore, _ := openSeededStore(t)
	for name, store := range map[string]control.Store{
		"postgres": postgresStore,
		"memory": control.NewMemoryStoreWithSeed(time.Now, control.MemorySeed{
			AdminEmail: "admin@ohmyrasp.local", AdminPassword: integrationAdminPassword, AdminName: "Default Admin",
		}),
	} {
		t.Run(name, func(t *testing.T) { assertUnstorableTextIsRefused(t, store) })
	}
}

func assertUnstorableTextIsRefused(t *testing.T, store control.Store) {
	ctx := t.Context()
	admin, _, err := store.Login(ctx, "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	app, err := store.CreateApplication(ctx, admin.UserID, control.Application{Name: control.NewID("unstorable")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	password := "scoped-password"
	scoped, err := store.CreateUser(ctx, admin.UserID, control.User{
		Name: "Scoped", Email: control.NewID("scoped") + "@example.test",
		Roles: []control.Role{control.RoleSecurityEngineer}, AllowedApplicationIDs: []string{app.ID},
	}, password)
	if err != nil {
		t.Fatalf("create scoped user: %v", err)
	}
	scopedSession, _, err := store.Login(ctx, scoped.Email, password)
	if err != nil {
		t.Fatalf("login scoped user: %v", err)
	}
	handler := httpapi.NewServer(store, slog.New(slog.NewTextHandler(io.Discard, nil))).Routes()
	serve := func(method string, target string, headers map[string]string, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, request)
		return rec
	}
	session := func(token string) map[string]string { return map[string]string{"Authorization": "Bearer " + token} }
	notFound := map[string]any{"error": "not_found", "message": "The requested resource does not exist."}
	fieldError := func(pointer string) map[string]any {
		message := "must be UTF-8 text without NUL characters"
		return map[string]any{
			"error":   "invalid_request",
			"message": control.FieldName(pointer) + " " + message + ".",
			"fields":  []any{map[string]any{"path": pointer, "code": "invalid_format", "message": message}},
		}
	}

	for _, tc := range []struct {
		name, method, target string
		headers              map[string]string
		body                 string
		status               int
		want                 map[string]any
	}{
		{"admin: NUL in an application id", http.MethodDelete, "/api/v1/applications/app%00x", session(admin.Token), "", 404, notFound},
		{"admin: invalid UTF-8 in an application id", http.MethodDelete, "/api/v1/applications/app%FF", session(admin.Token), "", 404, notFound},
		{"admin: NUL in an event id", http.MethodPost, "/api/v1/events/evt%00/export-case", session(admin.Token), `{"kind":"attack"}`, 404, notFound},
		{"app-scoped: NUL in an agent id", http.MethodGet, "/api/v1/agents/%00", session(scopedSession.Token), "", 404, notFound},
		{"app-scoped: NUL in a policy id", http.MethodGet, "/api/v1/policies/pol%00", session(scopedSession.Token), "", 404, notFound},
		{"app-scoped: NUL in an event id", http.MethodPost, "/api/v1/events/%00/export-case", session(scopedSession.Token), `{"kind":"attack"}`, 404, notFound},
		{"app-scoped: NUL in an environment id", http.MethodGet, "/api/v1/applications/" + app.ID + "/environments/env%00/settings", session(scopedSession.Token), "", 404, notFound},
		{"app-scoped: NUL in a policy filter", http.MethodGet, "/api/v1/events?policy_id=%00", session(scopedSession.Token), "", 400, fieldError("/policy_id")},
		{"app-scoped: NUL in an agent filter", http.MethodGet, "/api/v1/events?agent_id=agt%00", session(scopedSession.Token), "", 400, fieldError("/agent_id")},
		{"app-scoped: invalid UTF-8 in an environment filter", http.MethodGet, "/api/v1/agents?application_id=" + app.ID + "&environment_id=%FF", session(scopedSession.Token), "", 400, fieldError("/environment_id")},
		{"admin: NUL in a policy filter", http.MethodGet, "/api/v1/events?policy_id=%00", session(admin.Token), "", 400, fieldError("/policy_id")},
		{"app-scoped: NUL in a body id of a write", http.MethodPost, "/api/v1/agents/batch-delete", session(scopedSession.Token), `{"ids":["agt_ok","agt\u0000"]}`, 400, fieldError("/ids/1")},
		{"app-scoped: NUL in a body id of a read", http.MethodPost, "/api/v1/policy-assignments/preview", session(scopedSession.Token),
			`{"policy_id":"pol\u0000","scope":{"kind":"application","application_id":"` + app.ID + `"}}`, 400, fieldError("/policy_id")},
		{"admin: NUL in a body string of a write", http.MethodPost, "/api/v1/applications", session(admin.Token), `{"name":"bad\u0000name"}`, 400, fieldError("/name")},
	} {
		rec := serve(tc.method, tc.target, tc.headers, tc.body)
		if rec.Code != tc.status {
			t.Errorf("%s: expected %d, got %d: %s", tc.name, tc.status, rec.Code, rec.Body.String())
			continue
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: body mismatch\n got: %s\nwant: %#v", tc.name, rec.Body.String(), tc.want)
		}
	}

	// An agent route authenticates the application before it answers for
	// an agent id no store can hold.
	agentHeaders := func(appID, secret string) map[string]string {
		return map[string]string{"X-OhMyRasp-App-ID": appID, "X-OhMyRasp-App-Secret": secret}
	}
	for _, tc := range []struct {
		name    string
		target  string
		headers map[string]string
		status  int
		code    string
	}{
		{"NUL in the agent id", "/api/v1/agents/agt%00/policy", agentHeaders(app.ID, app.Secret), 404, "agent_not_found"},
		{"NUL in the agent id, wrong secret", "/api/v1/agents/agt%00/policy", agentHeaders(app.ID, "wrong"), 401, "unauthorized"},
		{"invalid UTF-8 in the application id", "/api/v1/agents/agt_any/policy", agentHeaders("app\xff", app.Secret), 401, "unauthorized"},
	} {
		rec := serve(http.MethodGet, tc.target, tc.headers, "")
		var got struct{ Error string }
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != tc.status || got.Error != tc.code {
			t.Errorf("agent route, %s: expected %d %s, got %d: %s", tc.name, tc.status, tc.code, rec.Code, rec.Body.String())
		}
	}
}
