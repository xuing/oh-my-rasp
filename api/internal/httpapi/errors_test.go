package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func TestWriteErrorMapsDomainErrorsToTheErrorContract(t *testing.T) {
	server := NewServer(testStore(t, time.Now), discardLogger())
	for _, tc := range []struct {
		name   string
		err    error
		status int
		want   map[string]any
	}{
		{
			name:   "validation error lists its fields",
			err:    control.InvalidField("/environment_id", control.FieldRequired, "is required"),
			status: http.StatusBadRequest,
			want: map[string]any{
				"error":   "invalid_request",
				"message": "environment_id is required.",
				"fields":  []any{map[string]any{"path": "/environment_id", "code": "required", "message": "is required"}},
			},
		},
		{
			name: "validation error with several fields",
			err: control.ValidationError{Fields: []control.FieldError{
				{Path: "/name", Code: control.FieldRequired, Message: "is required"},
				{Path: "/rules/0/hook", Code: control.FieldInvalidType, Message: "must be a string"},
			}},
			status: http.StatusBadRequest,
			want: map[string]any{
				"error":   "invalid_request",
				"message": "name is required; rules.0.hook must be a string.",
				"fields": []any{
					map[string]any{"path": "/name", "code": "required", "message": "is required"},
					map[string]any{"path": "/rules/0/hook", "code": "invalid_type", "message": "must be a string"},
				},
			},
		},
		{
			name:   "conflict on a member points at it",
			err:    fmt.Errorf("create: %w", control.ConflictError{Resource: "application", Field: "/name", Message: "An application with this name already exists."}),
			status: http.StatusConflict,
			want: map[string]any{
				"error":   "conflict",
				"message": "An application with this name already exists.",
				"fields":  []any{map[string]any{"path": "/name", "code": "conflict", "message": "is already in use"}},
			},
		},
		{
			name:   "conflict without a member",
			err:    control.ConflictError{Resource: "policy_version", Message: "Try again."},
			status: http.StatusConflict,
			want:   map[string]any{"error": "conflict", "message": "Try again."},
		},
		{
			name:   "bare conflict sentinel",
			err:    control.ErrConflict,
			status: http.StatusConflict,
			want:   map[string]any{"error": "conflict", "message": "The request conflicts with the current state."},
		},
		{
			name:   "unauthorized",
			err:    control.ErrUnauthorized,
			status: http.StatusUnauthorized,
			want:   map[string]any{"error": "unauthorized", "message": "Authentication is required."},
		},
		{
			name:   "forbidden",
			err:    control.ErrForbidden,
			status: http.StatusForbidden,
			want:   map[string]any{"error": "forbidden", "message": "You do not have permission to do this."},
		},
		{
			name:   "agent not found",
			err:    control.ErrAgentNotFound,
			status: http.StatusNotFound,
			want:   map[string]any{"error": "agent_not_found", "message": "Agent not found."},
		},
		{
			name:   "wrapped not found keeps its detail as a sentence",
			err:    fmt.Errorf("%w: policy version not found", control.ErrNotFound),
			status: http.StatusNotFound,
			want:   map[string]any{"error": "not_found", "message": "Policy version not found."},
		},
		{
			name:   "wrapped invalid keeps its detail as a sentence",
			err:    fmt.Errorf("%w: application name is required", control.ErrInvalid),
			status: http.StatusBadRequest,
			want:   map[string]any{"error": "invalid_request", "message": "Application name is required."},
		},
		{
			name:   "bare invalid",
			err:    control.ErrInvalid,
			status: http.StatusBadRequest,
			want:   map[string]any{"error": "invalid_request", "message": "The request is invalid."},
		},
		{
			name:   "context added around a sentinel is not sent",
			err:    fmt.Errorf("decode stored setting %q: %w", "secret_table", control.ErrInvalid),
			status: http.StatusBadRequest,
			want:   map[string]any{"error": "invalid_request", "message": "The request is invalid."},
		},
		{
			name:   "unavailable",
			err:    control.ErrUnavailable,
			status: http.StatusServiceUnavailable,
			want:   map[string]any{"error": "unavailable", "message": "The service is temporarily unavailable. Try again later."},
		},
		{
			name:   "unknown errors are internal",
			err:    errors.New(`ERROR: relation "users" does not exist (SQLSTATE 42P01)`),
			status: http.StatusInternalServerError,
			want:   map[string]any{"error": "internal_error", "message": "The server could not complete the request."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			server.writeError(rec, tc.err)
			assertErrorBody(t, rec, tc.status, tc.want)
		})
	}
}

func TestRequestBodyDecodeErrorsNameTheMember(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	typeError := func(path string, message string) map[string]any {
		return map[string]any{
			"error":   "invalid_request",
			"message": control.FieldName(path) + " " + message + ".",
			"fields":  []any{map[string]any{"path": path, "code": "invalid_type", "message": message}},
		}
	}
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		want   map[string]any
	}{
		{"string", http.MethodPost, "/api/v1/applications", `{"name":5}`, typeError("/name", "must be a string")},
		{"nested array member", http.MethodPost, "/api/v1/policies/validate", `{"rules":[{"name":"a","hook":"sql","expression":"true"},{"name":"b","hook":5,"expression":"true"}]}`, typeError("/rules/1/hook", "must be a string")},
		{"integer", http.MethodPost, "/api/v1/policy-assignments", `{"action":"assign","scope":{"kind":"installation"},"expected_revision":0,"version":"two"}`, typeError("/version", "must be an integer")},
		{"boolean", http.MethodPatch, "/api/v1/alert-rules/alr_missing", `{"expected_revision":1,"enabled":"yes"}`, typeError("/enabled", "must be true or false")},
		{"array", http.MethodPost, "/api/v1/users", `{"email":"a@example.test","name":"N","password":"long-enough","roles":"admin","access":{"mode":"all","application_ids":[]}}`, typeError("/roles", "must be an array")},
		{"whole body", http.MethodPost, "/api/v1/applications", `[1]`, typeError("", "must be an object")},
		{"a format the binder parses", http.MethodPost, "/api/v1/users", `{"email":"not-an-email","name":"N","password":"long-enough","roles":["viewer"],"access":{"mode":"all","application_ids":[]}}`,
			map[string]any{"error": "invalid_request", "message": "email must be an email address.", "fields": []any{
				map[string]any{"path": "/email", "code": "invalid_format", "message": "must be an email address"},
			}}},
		{"empty body", http.MethodPost, "/api/v1/applications", ``, map[string]any{"error": "invalid_json", "message": "Request body is required."}},
		{"truncated", http.MethodPost, "/api/v1/applications", `{"name":"a"`, map[string]any{"error": "invalid_json", "message": "Request body is not valid JSON."}},
		{"syntax", http.MethodPost, "/api/v1/applications", `{"name" "a"}`, map[string]any{"error": "invalid_json", "message": "Request body is not valid JSON."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := client.rawBody(t, tc.method, tc.path, token, nil, tc.body)
			assertErrorBody(t, rec, http.StatusBadRequest, tc.want)
		})
	}
}

func TestAgentRoutesKeepInvalidJSONForUndecodableBodies(t *testing.T) {
	client := newTestClient(t)
	rec := client.rawBody(t, http.MethodPost, "/api/v1/events/attack", "", defaultAppHeaders(), `{"severity":5}`)
	assertErrorBody(t, rec, http.StatusBadRequest, map[string]any{
		"error":   "invalid_json",
		"message": "severity must be a string.",
		"fields":  []any{map[string]any{"path": "/severity", "code": "invalid_type", "message": "must be a string"}},
	})
}

func TestConsoleErrorResponsesUseTheSharedEnvelope(t *testing.T) {
	client := newTestClient(t)
	missing := client.raw(t, http.MethodGet, "/api/v1/applications", "", nil, nil)
	assertErrorBody(t, missing, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Authentication is required."})

	limited := newTestClientWithServer(t, NewServer(testStore(t, time.Now), discardLogger()).
		WithRateLimiter(staticLimiter{allowed: false}, 1, 30*time.Second))
	rec := limited.raw(t, http.MethodGet, "/api/v1/applications", "", nil, nil)
	assertErrorBody(t, rec, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "message": "Too many requests. Try again later."})
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("expected Retry-After 30, got %q", got)
	}
}

// Every failed sign-in with an email the contract allows gets the same
// answer after exactly one password comparison, against the dummy hash when
// no enabled account has the email, so neither the answer nor the work tells
// which emails exist. An email the contract refuses (an empty one) or no
// store can hold (NUL, bytes that are not UTF-8) is refused at /email before
// anything is looked up, the same way whichever account it would name.
func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	checks := &storetest.PasswordChecks{}
	store := testStore(t, time.Now).WithPasswordCheck(checks.Check)
	client := newTestClientWithServer(t, NewServer(store, discardLogger()))
	leaver, _ := client.createUser(t, "leaver@example.test", []control.Role{control.RoleViewer}, tenancy.All())
	disabled := true
	if _, err := storetest.EditUser(client.adminActor(t).In(t.Context()), store, leaver.ID, control.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	checks.Take()
	want := map[string]any{"error": "invalid_credentials", "message": "Email or password is incorrect."}
	for _, tc := range []struct {
		credentials map[string]any
		dummy       bool
	}{
		{map[string]any{"email": "nobody@example.test", "password": "change-me"}, true},
		{map[string]any{"email": "admin@ohmyrasp.local", "password": "not-the-password"}, false},
		{map[string]any{"email": "leaver@example.test", "password": testUserPassword}, true},
		{map[string]any{"email": "not an email", "password": "change-me"}, true},
		{map[string]any{"email": "admin@ohmyrasp.local\u001b", "password": "change-me"}, true},
		{map[string]any{"email": "admin@ohmyrasp.local\ufffd", "password": "change-me"}, true},
		{map[string]any{"email": strings.Repeat("a", control.MaxAccountEmailLength) + "@ohmyrasp.local", "password": "change-me"}, true},
	} {
		assertErrorBody(t, client.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, tc.credentials), http.StatusUnauthorized, want)
		if hashes := checks.Take(); len(hashes) != 1 || (hashes[0] == control.DummyPasswordHash) != tc.dummy {
			t.Errorf("sign-in with %#v: expected one comparison (against the dummy hash: %v), got %d", tc.credentials, tc.dummy, len(hashes))
		}
	}
	unstorable := map[string]any{"error": "invalid_request", "message": "email must be UTF-8 text without NUL characters.", "fields": []any{
		map[string]any{"path": "/email", "code": "invalid_format", "message": "must be UTF-8 text without NUL characters"},
	}}
	for _, tc := range []struct {
		body string
		want map[string]any
	}{
		{`{"email":"","password":"change-me"}`, map[string]any{"error": "invalid_request", "message": "email must be at least 1 character.", "fields": []any{
			map[string]any{"path": "/email", "code": "too_short", "message": "must be at least 1 character"},
		}}},
		{`{"email":"admin@ohmyrasp.local\u0000","password":"change-me"}`, unstorable},
		{"{\"email\":\"admin@ohmyrasp.local\xff\",\"password\":\"change-me\"}", unstorable},
	} {
		assertErrorBody(t, client.rawBody(t, http.MethodPost, "/api/v1/auth/login", "", nil, tc.body), http.StatusBadRequest, tc.want)
		if hashes := checks.Take(); len(hashes) != 0 {
			t.Errorf("sign-in with %q: expected no comparison, got %d", tc.body, len(hashes))
		}
	}
}

// Every account can sign in with its email as given, however it is padded:
// the longest email an account can have, with white space around it, is not
// refused for its length.
func TestTheLongestAccountEmailSignsInHoweverItIsPadded(t *testing.T) {
	client := newTestClient(t)
	email := strings.Repeat("l", control.MaxAccountEmailLength-len("@example.test")) + "@example.test"
	client.createUser(t, email, []control.Role{control.RoleViewer}, tenancy.All())
	for _, padded := range []string{email, "\n" + strings.Repeat(" ", 64) + email + "\t"} {
		rec := client.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": padded, "password": testUserPassword})
		if rec.Code != http.StatusOK {
			t.Errorf("sign-in with the %d-character email padded to %d characters: expected 200, got %d: %s", len(email), len(padded), rec.Code, rec.Body.String())
		}
	}
}

func TestAgentRegistrationRequiresAnEnvironment(t *testing.T) {
	client := newTestClient(t)
	missing := client.raw(t, http.MethodPost, "/api/v1/agents/register", "", defaultAppHeaders(), map[string]any{"hostname": "worker-1", "version": "1.0.0"})
	assertErrorBody(t, missing, http.StatusBadRequest, map[string]any{
		"error":   "invalid_request",
		"message": "environment_id is required.",
		"fields":  []any{map[string]any{"path": "/environment_id", "code": "required", "message": "is required"}},
	})
	unknown := client.raw(t, http.MethodPost, "/api/v1/agents/register", "", defaultAppHeaders(), map[string]any{"environment_id": "env_missing", "hostname": "worker-1", "version": "1.0.0"})
	assertErrorBody(t, unknown, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
}

// assertErrorBody checks the status and the complete error body, so an extra
// member (such as the retired string "status") fails the test.
func assertErrorBody(t *testing.T, rec *httptest.ResponseRecorder, status int, want map[string]any) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("expected %d, got %d: %s", status, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("expected application/json error body, got %q", got)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode error body: %v; body=%s", err, rec.Body.String())
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("error body mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

// The field codes the server sends are exactly the closed list the contract
// enumerates, which the console localizes: the constants control/errors.go
// declares, read from its source so a new constant cannot be forgotten here.
func TestFieldCodesAreTheContractsEnum(t *testing.T) {
	declared := declaredStrings(t, "../control/errors.go", "Field")
	var enumerated []string
	for _, value := range spec.Components.Schemas["FieldError"].Value.Properties["code"].Value.Enum {
		enumerated = append(enumerated, value.(string))
	}
	slices.Sort(declared)
	slices.Sort(enumerated)
	if !slices.Contains(declared, control.FieldIncorrect) || !slices.Equal(declared, enumerated) {
		t.Fatalf("control/errors.go declares field codes %q, the contract enumerates %q", declared, enumerated)
	}
}

// declaredStrings are the values of the string constants a source file
// declares under names with the prefix, in source order.
func declaredStrings(t *testing.T, path string, prefix string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if literal, ok := spec.Values[i].(*ast.BasicLit); ok && literal.Kind == token.STRING && strings.HasPrefix(name.Name, prefix) {
				value, _ := strconv.Unquote(literal.Value)
				declared = append(declared, value)
			}
		}
		return true
	})
	return declared
}
