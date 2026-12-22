package httpapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/plan"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// signedIn reports whether an operation with capability serves signed-in
// people: every one but a public or an agent's operation.
func signedIn(capability plan.Capability) bool {
	return capability != plan.Public && capability != plan.Agent
}

// Every operation the generated server serves is declared by the contract,
// with its capability; exactly those a signed-in person calls have a tenancy
// rule, which reads the request the operation receives.
func TestEverySignedInOperationHasATenancyRule(t *testing.T) {
	iface := reflect.TypeFor[generated.StrictServerInterface]()
	served := map[string]bool{}
	for i := range iface.NumMethod() {
		method := iface.Method(i)
		served[method.Name] = true
		planned, declared := plans[method.Name]
		if !declared {
			t.Errorf("%s is not declared by the contract", method.Name)
			continue
		}
		op, ruled := operations[method.Name]
		if ruled != signedIn(planned.Capability) {
			t.Errorf("%s needs %q, and has a tenancy rule: %v", method.Name, planned.Capability, ruled)
		}
		if !ruled {
			continue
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
			t.Errorf("tenancy rule %s names no strict operation", name)
		}
	}
}

// An operation whose scope rule can hide a resource from its caller with 404
// declares that answer: a read through any rule that checks a reference, when
// a role with a scope (any but administrator) holds its capability, and any
// operation addressing an environment by its application's path.
func TestOperationsThatHideResourcesDeclareNotFound(t *testing.T) {
	for path, item := range spec.Paths.Map() {
		for method, operation := range item.Operations() {
			name := strictName(operation.OperationID)
			capability := plans[name].Capability
			if !signedIn(capability) {
				continue
			}
			op := operations[name]
			read := method == http.MethodGet || op.reads
			scoped := capability == plan.Session || slices.ContainsFunc(permissionMatrix[permission(capability)], func(role control.Role) bool { return role != control.RoleAdmin })
			var hides bool
			switch op.scope.name {
			case "unscoped", "administrators":
			case "environment":
				hides = true
			default:
				hides = read && scoped
			}
			if hides && operation.Responses.Value("404") == nil {
				t.Errorf("%s %s (%s) can answer 404 but does not declare it", method, path, name)
			}
		}
	}
}

func TestPermissionsAreTheContractCapabilities(t *testing.T) {
	var declared []string
	for _, value := range spec.Components.Schemas["Capability"].Value.Enum {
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

// A capability the console is told about must gate something: GET /me lists
// the matrix's capabilities, so one that no operation of the contract needs
// any more would stay advertised until somebody noticed.
func TestEveryAdvertisedPermissionIsUsedByAnOperation(t *testing.T) {
	used := map[permission][]string{}
	for name, planned := range plans {
		if signedIn(planned.Capability) && planned.Capability != plan.Session {
			used[permission(planned.Capability)] = append(used[permission(planned.Capability)], name)
		}
	}
	for _, p := range permissions {
		if len(used[p]) == 0 {
			t.Errorf("%s is advertised by GET /me and no operation requires it", p)
		}
	}
	for p, names := range used {
		if !slices.Contains(permissions, p) {
			t.Errorf("%s is required by %v and never advertised by GET /me", p, names)
		}
	}
}

func TestMeReportsTheCallersAccessAndCapabilities(t *testing.T) {
	client := newTestClient(t)
	admin := client.request(t, http.MethodGet, "/api/v1/me", client.login(t), nil)
	_, viewerToken := client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, tenancy.Only("app_default"))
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

// lookupCounter counts the store lookups that authenticate a caller.
type lookupCounter struct {
	control.Store
	lookups atomic.Int32
}

func (c *lookupCounter) AuthorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) (control.AgentCredential, error) {
	c.lookups.Add(1)
	return c.Store.AuthorizeAgent(ctx, appID, appSecret, environmentID, agentID)
}

func (c *lookupCounter) UserForToken(ctx context.Context, token string) (control.User, error) {
	c.lookups.Add(1)
	return c.Store.UserForToken(ctx, token)
}

// Agent credentials authenticate agent operations only, and agent operations
// need them. A console operation refuses agent credentials before looking
// anything up, so the answer is the same whichever agent the path names; an
// agent operation refuses a session before binding its parameters.
func TestPrincipalsCannotUseEachOthersOperations(t *testing.T) {
	counter := &lookupCounter{Store: testStore(t, time.Now)}
	client := newTestClientWithServer(t, NewServer(counter, discardLogger()))
	token := client.login(t)
	own := client.registerAgent(t, defaultAppHeaders(), "env_default", "own-1")
	app, envID := client.createApplication(t, "Private reports")
	foreign := client.registerAgent(t, appHeaders(app.ID, app.Secret), envID, "foreign-1")
	unauthorized := map[string]any{"error": "unauthorized", "message": "Authentication is required."}

	counter.lookups.Store(0)
	for _, headers := range []map[string]string{
		defaultAppHeaders(),
		appHeaders("app_default", "wrong-secret"),
		{"X-OhMyRasp-App-Secret": "dev-app-secret"},
		{"X-OhMyRasp-App-ID": "app_default", "X-OhMyRasp-App-Secret": "dev-app-secret", "Authorization": "Bearer " + token},
	} {
		for _, path := range []string{"/api/v1/me", "/api/v1/agents/" + own, "/api/v1/agents/" + foreign, "/api/v1/agents/agt_missing"} {
			assertErrorBody(t, client.raw(t, http.MethodGet, path, "", headers, nil), http.StatusUnauthorized, unauthorized)
		}
	}
	if n := counter.lookups.Load(); n != 0 {
		t.Fatalf("expected agent credentials on console operations to be refused before any lookup, got %d lookups", n)
	}

	// Presence refuses, whatever the values: a repeated header whose first
	// value is empty still carries application credentials.
	for _, header := range []string{"X-OhMyRasp-App-ID", "X-OhMyRasp-App-Secret"} {
		for _, values := range [][]string{{""}, {"", "app_default"}, {"", "dev-app-secret"}} {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			for _, value := range values {
				request.Header.Add(header, value)
			}
			rec := httptest.NewRecorder()
			client.handler.ServeHTTP(rec, request)
			assertErrorBody(t, rec, http.StatusUnauthorized, unauthorized)
		}
	}
	if n := counter.lookups.Load(); n != 0 {
		t.Fatalf("expected application credential headers on console operations to be refused before any lookup, got %d lookups", n)
	}

	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/v1/agents/" + own + "/policy", nil},
		{http.MethodGet, "/api/v1/agents/agt_any/policy", nil},
		{http.MethodPost, "/api/v1/agents/" + own + "/heartbeat", map[string]any{"status": "online"}},
		{http.MethodPost, "/api/v1/agents/register", map[string]any{}},
		{http.MethodPost, "/api/v1/events/batch", map[string]any{}},
		{http.MethodPost, "/api/v1/dependencies", map[string]any{}},
	} {
		assertErrorBody(t, client.raw(t, tc.method, tc.path, token, nil, tc.body), http.StatusUnauthorized, unauthorized)
	}
	if n := counter.lookups.Load(); n != 0 {
		t.Fatalf("expected a session on agent operations to be refused before any lookup, got %d lookups", n)
	}

	// Behind the edge, the registry refuses a user on an agent operation too.
	server := NewServer(testStore(t, time.Now), discardLogger())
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
}

// The handler Routes returns serves exactly the spec's operations, each
// behind its edge: a request at every declared method and pattern is
// answered by its edge (one that serves users or agents refuses a request
// without credentials), never by the fallbacks, which answer everything
// else. It is opaque: no router anything could be added to.
func TestRoutesServesExactlyTheSpecsOperations(t *testing.T) {
	handler := NewServer(testStore(t, time.Now), discardLogger()).Routes()
	if _, router := handler.(chi.Routes); router {
		t.Fatal("expected an opaque handler, got a router")
	}
	serve := func(method string, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		return rec
	}
	unauthorized := map[string]any{"error": "unauthorized", "message": "Authentication is required."}
	for pattern, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			target := pattern
			for _, parameter := range contract.parameters {
				if parameter.Value.In == openapi3.ParameterInPath {
					target = strings.Replace(target, "{"+parameter.Value.Name+"}", strings.Trim(string(mustJSON(t, minimalValue(t, parameter.Value.Schema.Value))), `"`), 1)
				}
			}
			rec := serve(method, target)
			switch plans[contract.operation].Capability {
			case plan.Public:
				if strings.Contains(rec.Body.String(), "No operation is served") {
					t.Errorf("%s %s: expected its edge to answer, got the fallback %d: %s", method, target, rec.Code, rec.Body.String())
				}
			default:
				assertErrorBody(t, rec, http.StatusUnauthorized, unauthorized)
			}
		}
	}
	notServed := map[string]any{"error": "not_found", "message": "No operation is served at this path."}
	assertErrorBody(t, serve(http.MethodGet, "/api/v1/nowhere"), http.StatusNotFound, notServed)
	assertErrorBody(t, serve(http.MethodGet, "/"), http.StatusNotFound, notServed)
	assertErrorBody(t, serve(http.MethodDelete, "/api/v1/me"), http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed", "message": "No operation is served with this method at this path."})
}

// serve takes only routes from its source: the source's fallbacks, those of
// a router mounted in it, and anything mounted that is not a route never
// answer; a middleware of the source's own, which would run before the
// edge, a handler mounted whole, or a declared operation left out stops it
// from serving at all.
func TestServeTakesOnlyRoutesFromItsSource(t *testing.T) {
	server := NewServer(testStore(t, time.Now), discardLogger())
	leak := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	terminating := func(http.Handler) http.Handler { return leak }
	operationRoutes := func(base chi.Router) chi.Router {
		generated.HandlerWithOptions(server.openAPIStrictHandler(), generated.ChiServerOptions{BaseRouter: base, ErrorHandlerFunc: server.writeParameterError})
		return base
	}
	answers := func(t *testing.T, handler http.Handler) {
		t.Helper()
		for _, tc := range []struct {
			method, target string
			status         int
			want           map[string]any
		}{
			{http.MethodGet, "/api/v1/nowhere", http.StatusNotFound, map[string]any{"error": "not_found", "message": "No operation is served at this path."}},
			{http.MethodDelete, "/api/v1/me", http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed", "message": "No operation is served with this method at this path."}},
			{http.MethodGet, "/api/v1/me", http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."}},
		} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
			assertErrorBody(t, rec, tc.status, tc.want)
		}
	}
	t.Run("the source's fallbacks", func(t *testing.T) {
		source := operationRoutes(chi.NewRouter())
		source.NotFound(leak)
		source.MethodNotAllowed(leak)
		answers(t, server.serve(source))
	})
	t.Run("a mounted router's fallbacks", func(t *testing.T) {
		mounted := operationRoutes(chi.NewRouter())
		mounted.NotFound(leak)
		mounted.MethodNotAllowed(leak)
		source := chi.NewRouter()
		source.NotFound(leak)
		source.Mount("/", mounted)
		answers(t, server.serve(source))
	})
	for _, tc := range []struct {
		name   string
		source func() chi.Router
		want   string
	}{
		{"a terminating middleware of the source", func() chi.Router {
			source := chi.NewRouter()
			source.Use(terminating)
			return operationRoutes(source)
		}, "1 middleware wrap the generated endpoint"},
		{"a terminating middleware of a mounted router", func() chi.Router {
			mounted := chi.NewRouter()
			mounted.Use(terminating)
			source := chi.NewRouter()
			source.Mount("/", operationRoutes(mounted))
			return source
		}, "1 middleware wrap the generated endpoint"},
		{"a handler mounted whole", func() chi.Router {
			source := operationRoutes(chi.NewRouter())
			source.Mount("/internal", leak)
			return source
		}, "/internal/*: the endpoint … is not a method of generated.ServerInterfaceWrapper"},
		{"a declared operation left out", func() chi.Router {
			wrapper := &generated.ServerInterfaceWrapper{Handler: server.openAPIStrictHandler()}
			source := chi.NewRouter()
			source.Get("/api/v1/me", wrapper.GetMe)
			return source
		}, "edge: the routes do not serve DELETE "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := tc.source()
			if message := panicMessage(func() { server.serve(source) }); !strings.HasPrefix(message, "edge: ") || !strings.Contains(message, tc.want) {
				t.Fatalf("expected serve to panic with %q, got %q", tc.want, message)
			}
		})
	}
}

// The edge fails closed: a route whose operation it cannot name, that serves
// another operation than the spec declares for it, or whose operation has no
// registry entry, stops the router from being built, so the server never
// serves a route without knowing its checks.
func TestBuildingTheRouterPanicsOnARouteTheEdgeCannotName(t *testing.T) {
	server := NewServer(testStore(t, time.Now), discardLogger())
	wrapper := generated.ServerInterfaceWrapper{Handler: server.openAPIStrictHandler()}
	inner := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { next.ServeHTTP(w, r) })
	}
	for _, tc := range []struct {
		name     string
		register func(chi.Router)
		want     string
	}{
		{"an endpoint that is not a generated wrapper method", func(r chi.Router) {
			r.Get("/api/v1/me", func(http.ResponseWriter, *http.Request) {})
		}, "edge: GET /api/v1/me: the endpoint … is not a method of generated.ServerInterfaceWrapper"},
		{"a generated endpoint behind an inner middleware", func(r chi.Router) {
			r.With(inner).Get("/api/v1/me", wrapper.GetMe)
		}, "edge: GET /api/v1/me: 1 middleware wrap the generated endpoint"},
		{"a generated endpoint wrapped by hand", func(r chi.Router) {
			r.Get("/api/v1/me", inner(http.HandlerFunc(wrapper.GetMe)).ServeHTTP)
		}, "edge: GET /api/v1/me: the endpoint … is not a method of generated.ServerInterfaceWrapper"},
		{"a generated endpoint at another operation's route", func(r chi.Router) {
			r.Get("/api/v1/me", wrapper.ListUsers)
		}, "edge: GET /api/v1/me: the endpoint serves ListUsers, which the contract does not declare at this route"},
		{"a generated endpoint under a method the spec does not declare", func(r chi.Router) {
			r.Post("/api/v1/me", wrapper.GetMe)
		}, "edge: POST /api/v1/me: the endpoint serves GetMe, which the contract does not declare at this route"},
		{"an operation without a tenancy rule", func(r chi.Router) {
			r.Get("/api/v1/me", wrapper.GetMe)
			entry := operations["GetMe"]
			delete(operations, "GetMe")
			t.Cleanup(func() { operations["GetMe"] = entry })
		}, "edge: GET /api/v1/me: operation GetMe serves signed-in people and has no tenancy rule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := chi.NewRouter()
			tc.register(routes)
			if message := panicMessage(func() { server.serve(routes) }); message != tc.want {
				t.Fatalf("expected building the router to panic with %q, got %q", tc.want, message)
			}
		})
	}
}

// panicMessage is what build panics with, the name of an endpoint that is
// not a generated method elided: how a function is named is up to the
// toolchain and the router, and the edge names it only to help a reader.
func panicMessage(build func()) (message string) {
	defer func() {
		message, _ = recover().(string)
		message = endpointFunction.ReplaceAllLiteralString(message, "the endpoint … is not")
	}()
	build()
	return ""
}

var endpointFunction = regexp.MustCompile(`the endpoint \S+ is not`)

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
		path string
		want map[string]any
	}{
		{"/api/v1/agents?ignored=maybe", field("ignored", "invalid_type", "must be true or false")},
		{"/api/v1/agents?offset=1.5", field("offset", "invalid_type", "must be an integer")},
		{"/api/v1/events?from=yesterday", field("from", "invalid_format", "must be an RFC 3339 date-time")},
	} {
		assertErrorBody(t, client.raw(t, http.MethodGet, tc.path, token, nil, nil), http.StatusBadRequest, tc.want)
	}
}

func TestDeclaredOperationsWithoutAHandlerAnswerNotImplemented(t *testing.T) {
	client := newTestClient(t)
	rec := client.raw(t, http.MethodPost, "/api/v1/maintenance/cleanup", client.login(t), nil, map[string]any{
		"before": "2026-01-01T00:00:00Z", "scope": "installation", "classes": []string{"events"}, "dry_run": true,
	})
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
	f.user, f.token = client.createUser(t, "scoped@example.test", []control.Role{control.RoleSecurityEngineer}, tenancy.Only("app_default"))

	for _, target := range []struct {
		appID, secret, envID string
		agent, event         *string
	}{
		{app.ID, app.Secret, envID, &f.agent, &f.event},
		{"app_default", "dev-app-secret", "env_default", &f.ownAgent, &f.ownEvent},
	} {
		agent, err := storetest.RegisterAgent(ctx, store, target.appID, target.secret, control.Agent{EnvironmentID: target.envID, Hostname: "reports-1"})
		if err != nil {
			t.Fatal(err)
		}
		event, err := store.IngestEvent(client.agentOf(t, target.appID), control.SecurityEvent{ApplicationID: target.appID, EnvironmentID: target.envID, AgentID: agent.ID, Type: "attack", Hook: "sql", Severity: "high", Message: "probe"})
		if err != nil {
			t.Fatal(err)
		}
		*target.agent, *target.event = agent.ID, event.ID
	}
	for _, target := range []struct {
		appID string
		id    *string
	}{{app.ID, &f.policy}, {"app_default", &f.ownPolicy}, {"", &f.orgPolicy}} {
		policy, err := store.CreatePolicy(client.adminActor(t).In(ctx), control.PolicyDraft{ApplicationID: target.appID, Name: "Policy of " + cmp.Or(target.appID, "the installation")})
		if err != nil {
			t.Fatal(err)
		}
		*target.id = policy.ID
	}
	f.rule = client.createAlertRule(t, control.AlertRule{ApplicationID: app.ID, Name: "Private alert", EventType: "attack", Severity: "high", Target: "https://hooks.example.test/a"})
	f.orgRule = client.createAlertRule(t, control.AlertRule{Name: "Installation alert", EventType: "attack", Severity: "high", Target: "https://hooks.example.test/b"})
	return f
}

func (f scopeFixture) deniedWrites(t *testing.T, operation string) int {
	t.Helper()
	denied, err := f.client.store.ListAuditLogs(t.Context(), control.AuditFilter{ActorID: f.user.ID, Action: "access.denied", Resource: operation}, nil, control.MaxAuditPageSize)
	if err != nil {
		t.Fatal(err)
	}
	count := len(denied.Items)
	return count
}

// What a scoped caller gets: another application's resource is hidden from
// a read and refused, audited, to a write. Anything in scope gets the
// operation's own answer, named per case.
const (
	hiddenRead   = http.StatusNotFound
	refusedWrite = http.StatusForbidden
)

// Each resolver kind hides another application's resource from a read with
// 404 and refuses a write with 403 and an access.denied audit entry. In
// scope, the request passes authorization and reaches the operation, which
// gives its own answer.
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
		{"application path write", "UpdateApplication", http.MethodPatch, "/api/v1/applications/" + f.app, map[string]any{"expected_revision": 1, "description": "d"}, refusedWrite},
		{"own application", "GetApplication", http.MethodGet, "/api/v1/applications/app_default", nil, http.StatusOK},
		{"installation-wide policy create", "CreatePolicy", http.MethodPost, "/api/v1/policies", map[string]any{"name": "Global"}, refusedWrite},
		{"own application policy create", "CreatePolicy", http.MethodPost, "/api/v1/policies", map[string]any{"name": "Mine", "application_id": "app_default"}, http.StatusCreated},
		{"environment filter read", "ListEvents", http.MethodGet, "/api/v1/events?application_id=" + f.app + "&environment_id=" + f.env, nil, hiddenRead},
		{"own environment filter", "ListEvents", http.MethodGet, "/api/v1/events?application_id=app_default&environment_id=env_default", nil, http.StatusOK},
		{"environment path read", "GetEnvironmentSettings", http.MethodGet, "/api/v1/applications/" + f.app + "/environments/" + f.env + "/settings", nil, hiddenRead},
		{"environment path write", "UpdateEnvironmentSettings", http.MethodPatch, "/api/v1/applications/" + f.app + "/environments/" + f.env + "/settings", map[string]any{"expected_revision": "0"}, refusedWrite},
		{"own environment path", "GetEnvironmentSettings", http.MethodGet, "/api/v1/applications/app_default/environments/env_default/settings", nil, http.StatusOK},
		{"agent read", "GetAgent", http.MethodGet, "/api/v1/agents/" + f.agent, nil, hiddenRead},
		{"agent write", "DeleteAgent", http.MethodDelete, "/api/v1/agents/" + f.agent, nil, refusedWrite},
		{"own agent", "UpdateAgent", http.MethodPatch, "/api/v1/agents/" + f.ownAgent, map[string]any{"expected_revision": 1, "alias": "Mine"}, http.StatusOK},
		{"event read", "GetEvent", http.MethodGet, "/api/v1/events/" + f.event, nil, hiddenRead},
		{"event export reads", "ExportEventCase", http.MethodPost, "/api/v1/events/" + f.event + "/export-case", map[string]any{"kind": "benign"}, hiddenRead},
		{"rule test against an event reads", "TestPolicyRule", http.MethodPost, "/api/v1/policies/test", map[string]any{"event_id": f.event, "rule": map[string]any{"name": "r", "hook": "sql", "expression": "true"}}, hiddenRead},
		{"own event", "GetEvent", http.MethodGet, "/api/v1/events/" + f.ownEvent, nil, http.StatusOK},
		{"policy read", "GetPolicy", http.MethodGet, "/api/v1/policies/" + f.policy, nil, hiddenRead},
		{"policy write", "UpdatePolicy", http.MethodPatch, "/api/v1/policies/" + f.policy, map[string]any{"expected_revision": 1, "description": "d"}, refusedWrite},
		{"installation-wide policy read", "GetPolicy", http.MethodGet, "/api/v1/policies/" + f.orgPolicy, nil, http.StatusOK},
		{"installation-wide policy write", "CreatePolicyVersion", http.MethodPost, "/api/v1/policies/" + f.orgPolicy + "/versions", map[string]any{"based_on_latest": 0, "rules": []any{map[string]any{"name": "r", "hook": "sql", "expression": "true"}}}, refusedWrite},
		{"own policy write", "UpdatePolicy", http.MethodPatch, "/api/v1/policies/" + f.ownPolicy, map[string]any{"expected_revision": 1, "description": "Mine"}, http.StatusOK},
		{"installation-wide write", "CreateApplication", http.MethodPost, "/api/v1/applications", map[string]any{"name": "Another"}, refusedWrite},
		{"environment create in another application", "CreateEnvironment", http.MethodPost, "/api/v1/applications/" + f.app + "/environments", map[string]any{"name": "qa", "kind": "test"}, refusedWrite},
		{"environment update in another application", "UpdateEnvironment", http.MethodPatch, "/api/v1/applications/" + f.app + "/environments/" + f.env, map[string]any{"expected_revision": 1, "name": "qa"}, refusedWrite},
		{"environment delete in another application", "DeleteEnvironment", http.MethodDelete, "/api/v1/applications/" + f.app + "/environments/" + f.env, nil, refusedWrite},
		{"environment of another application under an own path", "DeleteEnvironment", http.MethodDelete, "/api/v1/applications/app_default/environments/" + f.env, nil, hiddenRead},
		{"secret rotation of another application", "RotateApplicationSecret", http.MethodPost, "/api/v1/applications/" + f.app + "/secret/rotate", map[string]any{"expected_secret_version": 1}, refusedWrite},
		{"own environment update", "UpdateEnvironment", http.MethodPatch, "/api/v1/applications/app_default/environments/env_default", map[string]any{"expected_revision": 1, "kind": "staging"}, http.StatusOK},
		{"own secret rotation", "RotateApplicationSecret", http.MethodPost, "/api/v1/applications/app_default/secret/rotate", map[string]any{"expected_secret_version": 1}, http.StatusOK},
		{"assignment to another application", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "scope": map[string]any{"kind": "application", "application_id": f.app}}, refusedWrite},
		{"assignment to the installation", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "scope": map[string]any{"kind": "installation"}}, refusedWrite},
		{"assignment preview reads", "PreviewPolicyAssignment", http.MethodPost, "/api/v1/policy-assignments/preview", map[string]any{"action": "unassign", "scope": map[string]any{"kind": "environment", "application_id": f.app, "environment_id": f.env}}, hiddenRead},
		{"own assignment", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "policy_id": f.ownPolicy, "version": 1, "scope": map[string]any{"kind": "environment", "application_id": "app_default", "environment_id": "env_default"}}, http.StatusCreated},
		{"assignment of another application's policy", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "policy_id": f.policy, "version": 1, "scope": map[string]any{"kind": "application", "application_id": "app_default"}}, refusedWrite},
		{"assignment of a missing policy", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 0, "policy_id": "pol_missing", "version": 1, "scope": map[string]any{"kind": "application", "application_id": "app_default"}}, refusedWrite},
		{"assignment preview of another application's policy", "PreviewPolicyAssignment", http.MethodPost, "/api/v1/policy-assignments/preview", map[string]any{"action": "assign", "policy_id": f.policy, "version": 1, "scope": map[string]any{"kind": "application", "application_id": "app_default"}}, hiddenRead},
		{"assignment of an installation-wide policy", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 1, "policy_id": f.orgPolicy, "version": 1, "scope": map[string]any{"kind": "application", "application_id": "app_default"}}, http.StatusCreated},
		{"assignment of an own policy", "CreatePolicyAssignment", http.MethodPost, "/api/v1/policy-assignments", map[string]any{"action": "assign", "expected_revision": 2, "policy_id": f.ownPolicy, "version": 1, "scope": map[string]any{"kind": "application", "application_id": "app_default"}}, http.StatusCreated},
		{"agent filter read", "ListEvents", http.MethodGet, "/api/v1/events?agent_id=" + f.agent, nil, hiddenRead},
		{"missing agent filter", "ListEvents", http.MethodGet, "/api/v1/events?agent_id=agt_missing", nil, hiddenRead},
		{"own agent filter", "ListEvents", http.MethodGet, "/api/v1/events?agent_id=" + f.ownAgent, nil, http.StatusOK},
		{"policy filter read", "GetEventFacets", http.MethodGet, "/api/v1/events/facets?policy_id=" + f.policy, nil, hiddenRead},
		{"installation-wide policy filter", "GetEventFacets", http.MethodGet, "/api/v1/events/facets?policy_id=" + f.orgPolicy, nil, http.StatusOK},
		{"agent and policy filters of facets", "GetEventFacets", http.MethodGet, "/api/v1/events/facets?agent_id=" + f.agent + "&policy_id=" + f.ownPolicy, nil, hiddenRead},
		{"policy filter of events", "ListEvents", http.MethodGet, "/api/v1/events?policy_id=" + f.policy, nil, hiddenRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.deniedWrites(t, tc.operation)
			rec := f.client.raw(t, tc.method, tc.path, f.token, nil, tc.body)
			switch tc.want {
			default:
				if rec.Code != tc.want {
					t.Fatalf("expected the operation's own answer %d, got %d: %s", tc.want, rec.Code, rec.Body.String())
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

// Every scope kind the contract declares is authorized by a rule of its
// own: a caller scoped to one application may assign a policy to that
// application or one of its environments, and to no other, nor to the
// installation. A kind added to the contract fails this test until it is
// given its rule and its cases here; until then it authorizes nothing,
// even for a caller with every application.
func TestEveryScopeKindHasItsOwnAuthorization(t *testing.T) {
	f := newScopeFixture(t)
	const inScope, notItsEnvironment = http.StatusCreated, http.StatusBadRequest
	cases := map[generated.ScopeKind][]struct {
		scope map[string]any
		want  int
	}{
		generated.ScopeKindInstallation: {
			{map[string]any{}, refusedWrite},
		},
		generated.ScopeKindApplication: {
			{map[string]any{"application_id": f.app}, refusedWrite},
			{map[string]any{"application_id": "app_default"}, inScope},
		},
		generated.ScopeKindEnvironment: {
			{map[string]any{"application_id": f.app, "environment_id": f.env}, refusedWrite},
			{map[string]any{"application_id": "app_default", "environment_id": f.env}, notItsEnvironment},
			{map[string]any{"application_id": "app_default", "environment_id": "env_default"}, inScope},
		},
	}
	declared := spec.Components.Schemas["ScopeKind"].Value.Enum
	if len(declared) != len(cases) {
		t.Errorf("the contract declares the scope kinds %v, this test knows %d", declared, len(cases))
	}
	for _, value := range declared {
		kind := generated.ScopeKind(value.(string))
		if len(cases[kind]) == 0 {
			t.Errorf("scope kind %q has no authorization cases: give it its own rule in assignmentScope, and its cases here", kind)
		}
		for _, tc := range cases[kind] {
			scope := maps.Clone(tc.scope)
			scope["kind"] = string(kind)
			list, err := f.client.store.ListPolicyAssignments(t.Context(), control.AssignmentQuery{})
			if err != nil {
				t.Fatal(err)
			}
			rec := f.client.raw(t, http.MethodPost, "/api/v1/policy-assignments", f.token, nil, map[string]any{"action": "assign", "expected_revision": list.Revision, "policy_id": f.ownPolicy, "version": 1, "scope": scope})
			switch tc.want {
			case inScope:
				if rec.Code != http.StatusCreated {
					t.Errorf("%v: expected the assignment to pass authorization and be made, got %d: %s", scope, rec.Code, rec.Body.String())
				}
			case refusedWrite:
				assertErrorBody(t, rec, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
			case notItsEnvironment:
				assertErrorBody(t, rec, http.StatusBadRequest, map[string]any{
					"error":   "invalid_request",
					"message": "scope.environment_id does not name an environment of this application.",
					"fields":  []any{map[string]any{"path": "/scope/environment_id", "code": "not_found", "message": "does not name an environment of this application"}},
				})
			}
		}
	}
	everyApplication := &access{scope: tenancy.All()}
	err := everyApplication.assignmentScope(t.Context(), generated.PolicyScope{Kind: "tenant", ApplicationId: new("app_default"), EnvironmentId: new("env_default")})
	var invalid control.ValidationError
	if err == nil || errors.As(err, &invalid) {
		t.Errorf("expected a scope kind without a rule to authorize nothing, got %v", err)
	}
}

// A restore names an assignment of its own scope. The caller who may not name
// another scope's, or any that does not exist, is refused the same way whether
// the change was prepared at the current revision or a stale one: the answer
// never says more than the revision would.
func TestRestoreSourceIsCheckedBeforeTheRevision(t *testing.T) {
	f := newScopeFixture(t)
	foreign := f.client.assign(t, installationScope, f.orgPolicy, 1)
	list, err := f.client.store.ListPolicyAssignments(t.Context(), control.AssignmentQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var refusal string
	for _, revision := range []int64{list.Revision, 0} {
		for _, source := range []string{foreign.ID, "pas_missing"} {
			t.Run(fmt.Sprintf("revision %d source %s", revision, source), func(t *testing.T) {
				before := f.deniedWrites(t, "CreatePolicyAssignment")
				rec := f.client.raw(t, http.MethodPost, "/api/v1/policy-assignments", f.token, nil, map[string]any{
					"scope": map[string]any{"kind": "application", "application_id": "app_default"}, "action": "restore", "assignment_id": source, "expected_revision": revision,
				})
				assertErrorBody(t, rec, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
				if refusal != "" && rec.Body.String() != refusal {
					t.Fatalf("the refusal differs between cases: %s and %s", refusal, rec.Body.String())
				}
				refusal = rec.Body.String()
				if denied := f.deniedWrites(t, "CreatePolicyAssignment") - before; denied != 1 {
					t.Fatalf("expected one access.denied entry, got %d", denied)
				}
			})
		}
	}
}

// A batch naming one resource outside the caller's applications is refused
// as a whole, and nothing in it changes; the same batch within scope is
// answered 200 with exactly the ids it changed.
func TestBatchesAreAuthorizedAsAWhole(t *testing.T) {
	f := newScopeFixture(t)
	forbidden := map[string]any{"error": "forbidden", "message": "You do not have permission to do this."}
	store := f.client.store
	// state reads where an event is: live, in the recycle bin, or gone.
	state := func(id string) string {
		t.Helper()
		event, err := store.GetEvent(tenancy.WithScope(t.Context(), tenancy.All()), id)
		switch {
		case errors.Is(err, control.ErrNotFound):
			return "purged"
		case err != nil:
			t.Fatal(err)
		case event.DeletedAt != nil:
			return "recycled"
		}
		return "live"
	}
	expectStates := func(context, own, other string) {
		t.Helper()
		if got := state(f.ownEvent); got != own {
			t.Fatalf("%s: expected the own event %s, got %s", context, own, got)
		}
		if got := state(f.event); got != other {
			t.Fatalf("%s: expected the other application's event %s, got %s", context, other, got)
		}
	}
	changedIDs := func(rec *httptest.ResponseRecorder) []string {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var report struct {
			IDs []string `json:"ids"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report.IDs
	}
	post := func(path string, ids ...string) *httptest.ResponseRecorder {
		return f.client.raw(t, http.MethodPost, path, f.token, nil, map[string]any{"ids": ids})
	}

	const deletePath, restorePath, purgePath = "/api/v1/events/recycle-bin/delete", "/api/v1/events/recycle-bin/restore", "/api/v1/events/recycle-bin/purge"
	for _, tc := range []struct {
		operation, path   string
		startOwn, startOf string
		endOwn            string
	}{
		{"DeleteEvents", deletePath, "live", "live", "recycled"},
		{"RestoreEvents", restorePath, "recycled", "recycled", "live"},
		{"PurgeEvents", purgePath, "recycled", "recycled", "purged"},
	} {
		// Put both events where the operation applies to them.
		for id, want := range map[string]string{f.ownEvent: tc.startOwn, f.event: tc.startOf} {
			if state(id) == "live" && want == "recycled" {
				if _, err := store.DeleteEvents(f.client.adminActor(t).In(t.Context()), []string{id}); err != nil {
					t.Fatal(err)
				}
			}
			if state(id) == "recycled" && want == "live" {
				if _, err := store.RestoreEvents(f.client.adminActor(t).In(t.Context()), []string{id}); err != nil {
					t.Fatal(err)
				}
			}
		}
		expectStates(tc.operation+" before", tc.startOwn, tc.startOf)

		assertErrorBody(t, post(tc.path, f.ownEvent, f.event), http.StatusForbidden, forbidden)
		expectStates(tc.operation+" after a mixed batch", tc.startOwn, tc.startOf)
		assertErrorBody(t, post(tc.path, f.ownEvent, "missing_id"), http.StatusForbidden, forbidden)
		expectStates(tc.operation+" after a batch naming a missing id", tc.startOwn, tc.startOf)
		if got := f.deniedWrites(t, tc.operation); got != 2 {
			t.Fatalf("%s: expected both refused batches to be audited, got %d", tc.operation, got)
		}

		if got := changedIDs(post(tc.path, f.ownEvent)); !slices.Equal(got, []string{f.ownEvent}) {
			t.Fatalf("%s: expected exactly the own event changed, got %v", tc.operation, got)
		}
		expectStates(tc.operation+" after the in-scope batch", tc.endOwn, tc.startOf)
	}

	// Agents: the batch is refused whole before the operation runs.
	mixed := post("/api/v1/agents/batch-delete", f.ownAgent, f.agent)
	assertErrorBody(t, mixed, http.StatusForbidden, forbidden)
	if f.deniedWrites(t, "DeleteAgents") != 1 {
		t.Fatal("DeleteAgents: expected the refused batch to be audited once")
	}
	if missing := post("/api/v1/agents/batch-delete", f.ownAgent, "missing_id"); missing.Code != http.StatusForbidden {
		t.Fatalf("DeleteAgents: expected a batch naming a missing id to be refused, got %d: %s", missing.Code, missing.Body.String())
	}
	if own := post("/api/v1/agents/batch-delete", f.ownAgent); own.Code == http.StatusForbidden || own.Code == http.StatusNotFound {
		t.Fatalf("DeleteAgents: expected an in-scope batch to pass authorization, got %d: %s", own.Code, own.Body.String())
	}
}

// A write refused because the caller lacks its capability is audited like
// one refused for its scope, inside the caller's applications or outside
// them; a refused read is not.
func TestWritesRefusedForACapabilityAreAudited(t *testing.T) {
	f := newScopeFixture(t)
	viewer, token := f.client.createUser(t, "viewer@example.test", []control.Role{control.RoleViewer}, tenancy.Only("app_default"))
	f.user, f.token = viewer, token
	forbidden := map[string]any{"error": "forbidden", "message": "You do not have permission to do this."}
	for _, tc := range []struct {
		operation, method, path string
		body                    any
		denied                  int
	}{
		{"DeleteApplication", http.MethodDelete, "/api/v1/applications/" + f.app, nil, 1},
		{"UpdateAgent", http.MethodPatch, "/api/v1/agents/" + f.ownAgent, map[string]any{"expected_revision": 1, "alias": "a"}, 1},
		{"ListAuditLogs", http.MethodGet, "/api/v1/audit-logs", nil, 0},
	} {
		before := f.deniedWrites(t, tc.operation)
		assertErrorBody(t, f.client.raw(t, tc.method, tc.path, f.token, nil, tc.body), http.StatusForbidden, forbidden)
		if denied := f.deniedWrites(t, tc.operation) - before; denied != tc.denied {
			t.Fatalf("%s: expected %d access.denied entries, got %d", tc.operation, tc.denied, denied)
		}
	}
}

// A restore naming an event of another application is refused as a whole
// and audited once; both events stay in the recycle bin.
func TestMixedTenantRestoreIsRefusedAsAWhole(t *testing.T) {
	f := newScopeFixture(t)
	ids := []string{f.ownEvent, f.event}
	if _, err := f.client.store.DeleteEvents(f.client.adminActor(t).In(t.Context()), ids); err != nil {
		t.Fatal(err)
	}
	rec := f.client.raw(t, http.MethodPost, "/api/v1/events/recycle-bin/restore", f.token, nil, map[string]any{"ids": ids})
	assertErrorBody(t, rec, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
	if denied := f.deniedWrites(t, "RestoreEvents"); denied != 1 {
		t.Fatalf("expected the refused restore to be audited once, got %d", denied)
	}
	deleted, err := f.client.store.ListEvents(tenancy.WithScope(t.Context(), tenancy.All()), control.EventFilter{Deleted: true}, nil, 10)
	if err != nil || len(deleted.Items) != 2 {
		t.Fatalf("expected both events to stay in the recycle bin, got %v (%v)", deleted.Items, err)
	}
}

// An app-scoped user exports a case from an event of their own application.
func TestAppScopedUsersExportCasesFromTheirEvents(t *testing.T) {
	f := newScopeFixture(t)
	rec := f.client.raw(t, http.MethodPost, "/api/v1/events/"+f.ownEvent+"/export-case", f.token, nil, map[string]any{"kind": "benign"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the export to succeed, got %d: %s", rec.Code, rec.Body.String())
	}
	var exported map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported["event_id"] != f.ownEvent || exported["kind"] != "benign" {
		t.Fatalf("expected the case of %s, got %#v", f.ownEvent, exported)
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
	refused := f.client.raw(t, http.MethodPatch, "/api/v1/users/"+testAdminID, f.token, nil, map[string]any{"expected_revision": 1, "name": "Renamed"})
	assertErrorBody(t, refused, http.StatusForbidden, map[string]any{"error": "forbidden", "message": "You do not have permission to do this."})
	if allowed := f.client.raw(t, http.MethodPatch, "/api/v1/users/"+f.user.ID, f.client.login(t), nil, map[string]any{"expected_revision": 1, "name": "Renamed"}); allowed.Code != http.StatusOK {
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
	if _, err := storetest.EditUser(f.client.adminActor(t).In(t.Context()), f.client.store, f.user.ID, control.UserPatch{Access: &control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: []string{f.app}}}); err != nil {
		t.Fatal(err)
	}
	if rec := f.client.raw(t, http.MethodGet, path, f.token, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected the new grant to apply, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := f.client.raw(t, http.MethodGet, "/api/v1/applications/app_default", f.token, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected the withdrawn grant to apply, got %d: %s", rec.Code, rec.Body.String())
	}
}
