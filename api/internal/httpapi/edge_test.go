package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// spaces is a body of JSON white space that counts what is read.
type spaces struct{ size, read int }

func (s *spaces) Read(p []byte) (int, error) {
	if s.read == s.size {
		return 0, io.EOF
	}
	n := min(len(p), s.size-s.read)
	for i := range p[:n] {
		p[i] = ' '
	}
	s.read += n
	return n, nil
}

// An operation that declares no body never reads one, however large: the
// edge does not buffer it and nothing after it can.
func TestOperationsWithoutABodyNeverReadOne(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "bodyless")
	for _, tc := range []struct {
		name, path string
		headers    map[string]string
	}{
		{"console", "/api/v1/me", authHeaders(token)},
		{"agent", "/api/v1/agents/" + agentID + "/policy", defaultAppHeaders()},
		{"public", "/v1/version", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &spaces{size: 64 << 20}
			request := httptest.NewRequest(http.MethodGet, tc.path, body)
			request.ContentLength = int64(body.size)
			for key, value := range tc.headers {
				request.Header.Set(key, value)
			}
			rec := httptest.NewRecorder()
			client.handler.ServeHTTP(rec, request)
			if rec.Code != http.StatusOK || body.read != 0 {
				t.Fatalf("expected 200 without reading the body, got %d after reading %d bytes: %s", rec.Code, body.read, rec.Body.String())
			}
		})
	}
}

// Every body an operation declares is bounded before it is read: console
// bodies by consoleBodyLimit, agent reports by agentBodyLimit, whether the
// length is declared or the body is chunked.
func TestEveryDeclaredBodyIsBounded(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	tooLarge := map[string]any{"error": "batch_too_large", "message": "Request body exceeds the maximum size."}
	padded := func(document string, size int) []byte {
		return append([]byte(document), bytes.Repeat([]byte(" "), size-len(document))...)
	}
	for _, tc := range []struct {
		name, path string
		headers    map[string]string
		body       []byte
		chunked    bool
		wantStatus int
	}{
		{"console, declared length", "/api/v1/applications", authHeaders(token), padded(`{"name":"bounded"}`, consoleBodyLimit+1), false, http.StatusBadRequest},
		{"console, chunked", "/api/v1/applications", authHeaders(token), padded(`{"name":"bounded"}`, consoleBodyLimit+1), true, http.StatusBadRequest},
		{"console, at the limit", "/api/v1/applications", authHeaders(token), padded(`{"name":"bounded"}`, consoleBodyLimit), true, 0},
		{"agent, declared length", "/api/v1/events/attack", defaultAppHeaders(), padded(`{}`, agentBodyLimit+1), false, http.StatusBadRequest},
		{"agent, chunked", "/api/v1/agents/register", defaultAppHeaders(), padded(`{}`, agentBodyLimit+1), true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(tc.body))
			if tc.chunked {
				request.ContentLength = -1
			}
			for key, value := range tc.headers {
				request.Header.Set(key, value)
			}
			rec := httptest.NewRecorder()
			client.handler.ServeHTTP(rec, request)
			if tc.wantStatus == 0 {
				if rec.Code == http.StatusBadRequest {
					t.Fatalf("expected a body at the limit to pass the edge, got %d: %s", rec.Code, rec.Body.String())
				}
				return
			}
			assertErrorBody(t, rec, http.StatusBadRequest, tooLarge)
		})
	}
}

// A JSON body is read as exactly one document, and the request is rebuilt
// from it, so the validator and the handler see the same members: data after
// the document, a member given twice, raw bytes that are not UTF-8, half a
// surrogate pair and an escaped NUL are refused at the member's pointer, even
// next to a number no float can hold.
func TestJSONBodiesAreOneCanonicalDocument(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "canonical")
	const unstorable = "must be UTF-8 text without NUL characters"
	fields := func(code string, envelope string, pairs ...string) map[string]any {
		wire := []any{}
		parts := []string{}
		for i := 0; i < len(pairs); i += 2 {
			wire = append(wire, map[string]any{"path": pairs[i], "code": code, "message": pairs[i+1]})
			parts = append(parts, control.FieldName(pairs[i])+" "+pairs[i+1])
		}
		return map[string]any{"error": envelope, "message": strings.Join(parts, "; ") + ".", "fields": wire}
	}
	notOneDocument := map[string]any{"error": "invalid_json", "message": "Request body must contain a single JSON value."}
	event := func(attributes string) string {
		return `{"application_id":"app_default","environment_id":"env_default","agent_id":"` + agentID + `","severity":"high","message":"m","attributes":` + attributes + `}`
	}
	for _, tc := range []struct {
		name, path string
		headers    map[string]string
		body       string
		want       map[string]any
	}{
		{"a second document", "/api/v1/agents/batch-delete", authHeaders(token), `{"ids":["agt_missing"]} {}`, notOneDocument},
		{"an escaped NUL beside an unrepresentable number", "/api/v1/agents/batch-delete", authHeaders(token), `{"ids":["agt\u0000"],"extra":1e999}`,
			fields("invalid_format", "invalid_request", "/ids/0", unstorable)},
		{"a member given twice", "/api/v1/policy-assignments/preview", authHeaders(token),
			`{"action":"unassign","scope":{"kind":"environment","environment_id":"env\u0000"},"scope":{"kind":"organization"}}`,
			map[string]any{"error": "invalid_request", "message": "scope is given more than once; scope.environment_id " + unstorable + ".", "fields": []any{
				map[string]any{"path": "/scope", "code": "invalid", "message": "is given more than once"},
				map[string]any{"path": "/scope/environment_id", "code": "invalid_format", "message": unstorable},
			}}},
		{"a nested member given twice", "/api/v1/policy-assignments/preview", authHeaders(token),
			`{"action":"unassign","scope":{"kind":"organization","kind":"application"}}`,
			fields("invalid", "invalid_request", "/scope/kind", "is given more than once")},
		{"raw bytes that are not UTF-8", "/api/v1/applications", authHeaders(token), "{\"name\":\"bad\xff\"}", fields("invalid_format", "invalid_request", "/name", unstorable)},
		{"a high surrogate alone", "/api/v1/applications", authHeaders(token), `{"name":"bad\ud800"}`, fields("invalid_format", "invalid_request", "/name", unstorable)},
		{"a low surrogate alone", "/api/v1/applications", authHeaders(token), `{"name":"bad\udc00x"}`, fields("invalid_format", "invalid_request", "/name", unstorable)},
		{"a NUL in a member name", "/api/v1/applications", authHeaders(token), `{"name":"ok","a\u0000b":1}`, fields("invalid_format", "invalid_request", "/a\x00b", unstorable)},
		{"a pointer that needs escaping", "/api/v1/applications", authHeaders(token), `{"name":"ok","a/b~c":"x\u0000"}`, fields("invalid_format", "invalid_request", "/a~1b~0c", unstorable)},
		{"every refused member, by pointer", "/api/v1/applications", authHeaders(token), `{"name":"bad\u0000","description":"x\u0000"}`,
			fields("invalid_format", "invalid_request", "/description", unstorable, "/name", unstorable)},

		{"agent: a NUL in the hostname", "/api/v1/agents/register", defaultAppHeaders(), `{"environment_id":"env_default","hostname":"bad\u0000","version":"1.0.0"}`,
			fields("invalid_format", "invalid_json", "/hostname", unstorable)},
		{"agent: a NUL in the environment id", "/api/v1/agents/register", defaultAppHeaders(), `{"environment_id":"env\u0000","hostname":"h","version":"1.0.0"}`,
			fields("invalid_format", "invalid_json", "/environment_id", unstorable)},
		{"agent: raw bytes that are not UTF-8", "/api/v1/agents/register", defaultAppHeaders(), "{\"environment_id\":\"env_default\",\"hostname\":\"bad\xff\",\"version\":\"1.0.0\"}",
			fields("invalid_format", "invalid_json", "/hostname", unstorable)},
		{"agent: a NUL in the heartbeat status", "/api/v1/agents/" + agentID + "/heartbeat", defaultAppHeaders(), `{"status":"online\u0000"}`,
			fields("invalid_format", "invalid_json", "/status", unstorable)},
		{"agent: a NUL deep in event attributes", "/api/v1/events/attack", defaultAppHeaders(), event(`{"request":{"uri":"/x\u0000"}}`),
			fields("invalid_format", "invalid_json", "/attributes/request/uri", unstorable)},
		{"agent: a member given twice", "/api/v1/events/attack", defaultAppHeaders(), event(`{"a":1,"a":2}`),
			fields("invalid", "invalid_json", "/attributes/a", "is given more than once")},
		{"agent: a second document", "/api/v1/events/attack", defaultAppHeaders(), event(`{}`) + `{}`, notOneDocument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertErrorBody(t, client.rawBody(t, http.MethodPost, tc.path, token, tc.headers, tc.body), http.StatusBadRequest, tc.want)
		})
	}

	// U+FFFD the request spells out, and a complete surrogate pair, are text.
	created := client.rawBody(t, http.MethodPost, "/api/v1/agents/register", "", defaultAppHeaders(), `{"environment_id":"env_default","hostname":"caf\ufffd \ud83d\ude00","version":"1.0.0"}`)
	var agent struct{ Hostname string }
	if err := json.Unmarshal(created.Body.Bytes(), &agent); created.Code != http.StatusCreated || err != nil || agent.Hostname != "caf\ufffd \U0001F600" {
		t.Fatalf("expected the hostname kept as sent, got %d: %s", created.Code, created.Body.String())
	}
}

// idRecorder records the application ids the store is asked to delete.
type idRecorder struct {
	control.Store
	mu  sync.Mutex
	ids []string
}

func (s *idRecorder) DeleteApplication(ctx context.Context, actorID string, appID string) error {
	s.mu.Lock()
	s.ids = append(s.ids, appID)
	s.mu.Unlock()
	return s.Store.DeleteApplication(ctx, actorID, appID)
}

// A path parameter is checked as the generated binder binds it: unescaped
// once, whether or not the client escaped more than it had to, so a needless
// escape cannot carry a NUL past the edge, and a literal percent sign is not
// decoded twice.
func TestPathParametersAreCheckedAsTheHandlerReceivesThem(t *testing.T) {
	store := &idRecorder{Store: testMemoryStore(time.Now)}
	client := newTestClientWithServer(t, NewServer(store, discardLogger()))
	token := client.login(t)
	for _, tc := range []struct {
		path   string
		status int
		stored []string
	}{
		{"/api/v1/applications/%61pp%00", http.StatusNotFound, nil},
		{"/api/v1/applications/%61pp%FF", http.StatusNotFound, nil},
		{"/api/v1/applications/%61pp_missing", http.StatusNotFound, []string{"app_missing"}},
		{"/api/v1/applications/app%25x", http.StatusNotFound, []string{"app%x"}},
		{"/api/v1/applications/%61pp%25x", http.StatusNotFound, []string{"app%x"}},
	} {
		store.ids = nil
		rec := client.raw(t, http.MethodDelete, tc.path, token, nil, nil)
		if rec.Code != tc.status || !reflect.DeepEqual(store.ids, tc.stored) {
			t.Errorf("DELETE %s: expected %d with the store asked for %q, got %d with %q: %s", tc.path, tc.status, tc.stored, rec.Code, store.ids, rec.Body.String())
		}
	}

	// An agent named with a needless escape is that agent.
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "escaped")
	escaped := "/api/v1/agents/%" + strings.ToUpper(hexByte(agentID[0])) + agentID[1:] + "/policy"
	if rec := client.raw(t, http.MethodGet, escaped, "", defaultAppHeaders(), nil); rec.Code != http.StatusOK {
		t.Fatalf("GET %s: expected the agent's policy, got %d: %s", escaped, rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		headers map[string]string
		status  int
		code    string
	}{
		{defaultAppHeaders(), http.StatusNotFound, "agent_not_found"},
		{appHeaders("app_default", "wrong"), http.StatusUnauthorized, "unauthorized"},
	} {
		rec := client.raw(t, http.MethodGet, "/api/v1/agents/%61gt%00/policy", "", tc.headers, nil)
		var got struct{ Error string }
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != tc.status || got.Error != tc.code {
			t.Errorf("an agent id holding a NUL: expected %d %s, got %d: %s", tc.status, tc.code, rec.Code, rec.Body.String())
		}
	}
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

// The edge checks only the query parameters an operation declares; the
// handler never sees the others, so they are ignored, as the binder ignores
// them.
func TestUndeclaredQueryParametersAreIgnored(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	if rec := client.raw(t, http.MethodGet, "/api/v1/me?unused=%00&other=%FF", token, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected undeclared parameters to be ignored, got %d: %s", rec.Code, rec.Body.String())
	}
	assertErrorBody(t, client.raw(t, http.MethodGet, "/api/v1/events?policy_id=%00", token, nil, nil), http.StatusBadRequest, map[string]any{
		"error":   "invalid_request",
		"message": "policy_id must be UTF-8 text without NUL characters.",
		"fields":  []any{map[string]any{"path": "/policy_id", "code": "invalid_format", "message": "must be UTF-8 text without NUL characters"}},
	})
}

// The sign-in throttle counts failures against the account the sign-in
// checked: it reads the email from the same document the handler binds, so
// a member that differs only in case cannot move the failures elsewhere.
func TestSignInThrottleCountsTheAccountSignInChecks(t *testing.T) {
	client := newTestClient(t)
	for i := range defaultLoginMaxFailures {
		body := `{"email":"admin@ohmyrasp.local","EMAIL":"decoy-` + string(rune('a'+i)) + `@example.test","password":"wrong-password"}`
		if rec := client.rawBody(t, http.MethodPost, "/api/v1/auth/login", "", nil, body); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	rec := client.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": "admin@ohmyrasp.local", "password": "change-me"})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected the admin account locked after %d failures, got %d: %s", defaultLoginMaxFailures, rec.Code, rec.Body.String())
	}
}
