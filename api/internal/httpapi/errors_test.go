package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestWriteErrorMapsDomainErrorsToTheErrorContract(t *testing.T) {
	server := NewServer(testMemoryStore(time.Now), discardLogger())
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
				{Path: "/rules/0/hook", Code: control.FieldNotAllowed, Message: "is not a supported hook"},
			}},
			status: http.StatusBadRequest,
			want: map[string]any{
				"error":   "invalid_request",
				"message": "name is required; rules.0.hook is not a supported hook.",
				"fields": []any{
					map[string]any{"path": "/name", "code": "required", "message": "is required"},
					map[string]any{"path": "/rules/0/hook", "code": "not_allowed", "message": "is not a supported hook"},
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
		{"nested array member", http.MethodPost, "/api/v1/policies/validate", `{"rules":[{"name":"a","hook":"sql","algorithm":"x","action":"block"},{"hook":5}]}`, typeError("/rules/1/hook", "must be a string")},
		{"integer", http.MethodPost, "/api/v1/policies/pol_missing/rollout", `{"version":"two"}`, typeError("/version", "must be an integer")},
		{"boolean", http.MethodPost, "/api/v1/agents/agt_missing/ignore", `{"ignored":"yes"}`, typeError("/ignored", "must be true or false")},
		{"array", http.MethodPost, "/api/v1/users", `{"roles":"admin"}`, typeError("/roles", "must be an array")},
		{"whole body", http.MethodPost, "/api/v1/applications", `[1]`, typeError("", "must be an object")},
		{"member decoder", http.MethodPost, "/api/v1/users", `{"email":"not-an-email","name":"N","password":"long-enough","roles":["viewer"]}`,
			map[string]any{"error": "invalid_request", "message": "Request body contains a value in the wrong format."}},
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

	limited := newTestClientWithServer(t, NewServer(testMemoryStore(time.Now), discardLogger()).
		WithRateLimiter(staticLimiter{allowed: false}, 1, 30*time.Second))
	rec := limited.raw(t, http.MethodGet, "/api/v1/applications", "", nil, nil)
	assertErrorBody(t, rec, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "message": "Too many requests. Try again later."})
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("expected Retry-After 30, got %q", got)
	}
}

func TestDuplicatesAnswerConflictNamingTheMember(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	client.request(t, http.MethodPost, "/api/v1/applications", token, map[string]any{"name": "Billing"})
	duplicateApp := client.raw(t, http.MethodPost, "/api/v1/applications", token, nil, map[string]any{"name": " Billing "})
	assertErrorBody(t, duplicateApp, http.StatusConflict, map[string]any{
		"error":   "conflict",
		"message": "An application with this name already exists.",
		"fields":  []any{map[string]any{"path": "/name", "code": "conflict", "message": "is already in use"}},
	})

	user := map[string]any{"email": "reviewer@example.test", "name": "Reviewer", "password": "reviewer-password", "roles": []string{"viewer"}}
	client.request(t, http.MethodPost, "/api/v1/users", token, user)
	user["email"] = "Reviewer@Example.test"
	duplicateUser := client.raw(t, http.MethodPost, "/api/v1/users", token, nil, user)
	assertErrorBody(t, duplicateUser, http.StatusConflict, map[string]any{
		"error":   "conflict",
		"message": "A user with this email already exists.",
		"fields":  []any{map[string]any{"path": "/email", "code": "conflict", "message": "is already in use"}},
	})
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	created := client.request(t, http.MethodPost, "/api/v1/users", token, map[string]any{
		"email": "leaver@example.test", "name": "Leaver", "password": "leaver-password", "roles": []string{"viewer"},
	})
	client.request(t, http.MethodPut, "/api/v1/users/"+created["id"].(string), token, map[string]any{
		"name": "Leaver", "roles": []string{"viewer"}, "disabled": true,
	})
	want := map[string]any{"error": "invalid_credentials", "message": "Email or password is incorrect."}
	for _, credentials := range []map[string]any{
		{"email": "nobody@example.test", "password": "change-me"},
		{"email": "admin@ohmyrasp.local", "password": "not-the-password"},
		{"email": "leaver@example.test", "password": "leaver-password"},
	} {
		rec := client.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, credentials)
		assertErrorBody(t, rec, http.StatusUnauthorized, want)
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
