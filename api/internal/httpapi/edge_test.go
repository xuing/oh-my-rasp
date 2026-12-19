package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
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

// Every body an operation declares is bounded by its operation's budget,
// all 41 of them: a body over its bytes is refused before it is read,
// whether its length is declared or it is chunked, and one at its bytes is
// read; a document with one value too many, or nested one level too deep,
// is refused once, without the rest of it parsed.
func TestEveryDeclaredBodyIsBounded(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "bounded")
	refusal := func(message string) map[string]any {
		return map[string]any{"error": "batch_too_large", "message": message}
	}
	bodies := 0
	for pattern, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			if contract.body == nil {
				continue
			}
			bodies++
			op := operations[contract.operation]
			target, headers := strings.Replace(pattern, "{agentID}", agentID, 1), defaultAppHeaders()
			for _, parameter := range contract.parameters {
				if parameter.Value.In == openapi3.ParameterInPath {
					target = strings.Replace(target, "{"+parameter.Value.Name+"}", strings.Trim(string(mustJSON(t, minimalValue(t, parameter.Value.Schema.Value))), `"`), 1)
				}
			}
			if op.principal != principalAgent {
				headers = authHeaders(token)
			}
			budget := op.body
			padded := func(document string, size int64) []byte {
				return append([]byte(document), bytes.Repeat([]byte(" "), int(size)-len(document))...)
			}
			for _, tc := range []struct {
				name    string
				body    []byte
				chunked bool
				want    map[string]any
			}{
				{"over its bytes, declared", padded(`{}`, budget.bytes+1), false, refusal("Request body exceeds the maximum size.")},
				{"over its bytes, chunked", padded(`{}`, budget.bytes+1), true, refusal("Request body exceeds the maximum size.")},
				{"at its bytes, chunked", padded(`{}`, budget.bytes), true, nil},
				{"one value too many", []byte(`{"x":[` + strings.Repeat("0,", budget.values-2) + `0]}`), false, refusal("Request body holds more JSON values than this operation takes.")},
				{"one level too deep", []byte(`{"x":` + strings.Repeat("[", budget.depth) + `0` + strings.Repeat("]", budget.depth) + `}`), false, refusal("Request body nests deeper than this operation takes.")},
			} {
				request := httptest.NewRequest(method, target, bytes.NewReader(tc.body))
				if tc.chunked {
					request.ContentLength = -1
				}
				request.Header.Set("Content-Type", "application/json")
				for key, value := range headers {
					request.Header.Set(key, value)
				}
				rec := httptest.NewRecorder()
				client.handler.ServeHTTP(rec, request)
				if tc.want != nil {
					var got map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusBadRequest || err != nil || !reflect.DeepEqual(got, tc.want) {
						t.Errorf("%s %s: expected 400 %v, got %d: %s", contract.operation, tc.name, tc.want, rec.Code, rec.Body.String())
					}
				} else if strings.Contains(rec.Body.String(), "batch_too_large") {
					t.Errorf("%s %s: expected the body read, got %d: %s", contract.operation, tc.name, rec.Code, rec.Body.String())
				}
			}
		}
	}
	if bodies != 41 {
		t.Errorf("expected the 41 bodies the contract declares, found %d", bodies)
	}
}

// A body sent chunked over a real connection, its length unknown until it
// ends, is read within its budget and refused past it.
func TestAChunkedBodyIsBoundedOnTheWire(t *testing.T) {
	client := newTestClient(t)
	server := httptest.NewServer(client.handler)
	defer server.Close()
	signIn := func(body io.Reader) (*http.Response, map[string]any) {
		request, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/auth/login", body)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.TransferEncoding = []string{"chunked"}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var answer map[string]any
		_ = json.NewDecoder(response.Body).Decode(&answer)
		return response, answer
	}
	credentials := `{"email":"admin@ohmyrasp.local","password":"change-me"}`
	if response, answer := signIn(io.MultiReader(strings.NewReader(credentials), strings.NewReader(strings.Repeat(" ", int(smallForm.bytes)-len(credentials))))); response.StatusCode != http.StatusOK {
		t.Fatalf("expected a chunked sign-in at its budget to succeed, got %d: %v", response.StatusCode, answer)
	}
	response, answer := signIn(io.MultiReader(strings.NewReader(credentials), strings.NewReader(strings.Repeat(" ", int(smallForm.bytes)-len(credentials)+1))))
	if want := map[string]any{"error": "batch_too_large", "message": "Request body exceeds the maximum size."}; response.StatusCode != http.StatusBadRequest || !reflect.DeepEqual(answer, want) {
		t.Fatalf("expected a chunked sign-in over its budget refused with %v, got %d: %v", want, response.StatusCode, answer)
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
// A reader that matched names case-insensitively, the last match winning,
// over the document the binder is handed, whose keys are sorted, would take
// a decoy: "EMAIL" sorts before "email", and "emaİl" after it, which
// strings.ToLower makes "email" (Go's own decoder does not fold U+0130).
func TestSignInThrottleCountsTheAccountSignInChecks(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	for i := range defaultLoginMaxFailures {
		decoy := "decoy-" + string(rune('a'+i))
		body := `{"EMAIL":"` + decoy + `-before@example.test","email":"admin@ohmyrasp.local","emaİl":"` + decoy + `-after@example.test","password":"wrong-password"}`
		if rec := client.rawBody(t, http.MethodPost, "/api/v1/auth/login", "", nil, body); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d: %s", i, rec.Code, rec.Body.String())
		}
		if requests := dispatched.take("Login"); len(requests) != 1 || string(requests[0].(generated.LoginRequestObject).Body.Email) != "admin@ohmyrasp.local" {
			t.Fatalf("attempt %d: expected sign-in to check admin@ohmyrasp.local, it received %v", i, requests)
		}
	}
	rec := client.raw(t, http.MethodPost, "/api/v1/auth/login", "", nil, map[string]any{"email": "admin@ohmyrasp.local", "password": "change-me"})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected the admin account locked after %d failures, got %d: %s", defaultLoginMaxFailures, rec.Code, rec.Body.String())
	}
}

// A body sent slower than bodyReadTimeout allows is cut off: the server
// answers that it could not read it, without waiting on the client, and
// gives back the body's share of inFlightBodyBytes.
func TestABodyThatTricklesIsCutOffAtItsDeadline(t *testing.T) {
	defer func(timeout time.Duration) { bodyReadTimeout = timeout }(bodyReadTimeout)
	bodyReadTimeout = 200 * time.Millisecond
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	listener := httptest.NewServer(server.Routes())
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"email\":"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("expected an answer before the client gave up after 5s, got %v", err)
	}
	defer response.Body.Close()
	var answer map[string]any
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"error": "invalid_json", "message": "Request body could not be read."}
	if response.StatusCode != http.StatusBadRequest || !reflect.DeepEqual(answer, want) {
		t.Fatalf("expected 400 %v, got %d %v", want, response.StatusCode, answer)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected the body cut off near its %v deadline, took %v", bodyReadTimeout, elapsed)
	}
	if !holdsNoBodies(server) {
		t.Fatal("expected the trickling body's share of inFlightBodyBytes given back")
	}
}

// holdsNoBodies reports whether the whole admission pool is free: every
// request the server admitted has given its share back.
func holdsNoBodies(s *Server) bool {
	if !s.bodies.TryAcquire(inFlightBodyBytes) {
		return false
	}
	s.bodies.Release(inFlightBodyBytes)
	return true
}

// panickingBody panics when it is read.
type panickingBody struct{}

func (panickingBody) Read([]byte) (int, error) { panic("the body broke") }

// A request that panics while the server holds its body, here as the body
// is read, gives its share of the admission pool back: the share is given
// back by whoever took it, however the request ends.
func TestAPanicWhileABodyIsHeldGivesItsShareBack(t *testing.T) {
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	handler := server.Routes()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", panickingBody{})
	request.ContentLength = 64
	request.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected the recovered panic answered 500, got %d: %s", rec.Code, rec.Body.String())
	}
	if !holdsNoBodies(server) {
		t.Fatal("expected the panicking request's share of the admission pool given back")
	}
}

// Request bodies wait for room among the bytes the server holds
// (inFlightBodyBytes), each counted at its declared length or, chunked, at
// its operation's whole budget, and are refused as a rate limit when no
// room comes within bodyAdmissionWait.
func TestBodiesWaitForRoomAmongTheBytesHeld(t *testing.T) {
	defer func(wait time.Duration) { bodyAdmissionWait = wait }(bodyAdmissionWait)
	bodyAdmissionWait = 50 * time.Millisecond
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	client := newTestClientWithServer(t, server)
	credentials := `{"email":"admin@ohmyrasp.local","password":"change-me"}`
	signIn := func(chunked bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(credentials))
		request.Header.Set("Content-Type", "application/json")
		if chunked {
			request.ContentLength = -1
		}
		rec := httptest.NewRecorder()
		client.handler.ServeHTTP(rec, request)
		return rec
	}
	held := int64(inFlightBodyBytes - len(credentials))
	if !server.bodies.TryAcquire(held) {
		t.Fatal("expected the server to hold no bodies")
	}
	if rec := signIn(false); rec.Code != http.StatusOK {
		t.Fatalf("expected a body that fits the room left read, got %d: %s", rec.Code, rec.Body.String())
	}
	rec := signIn(true)
	assertErrorBody(t, rec, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "message": "The server is busy with other requests. Try again shortly."})
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("expected Retry-After 1, got %q", got)
	}
	server.bodies.Release(held)
	if rec := signIn(true); rec.Code != http.StatusOK {
		t.Fatalf("expected a chunked body read once there is room for its budget, got %d: %s", rec.Code, rec.Body.String())
	}
}

// A refusal lists the failing members up to its bounds, 100 members and
// 16 KiB of pointer text, and says when it lists only some.
func TestARefusalSaysWhenItListsOnlySomeMembers(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	type refusal struct {
		Fields []struct {
			Path string `json:"path"`
		} `json:"fields"`
		Truncated *bool `json:"fields_truncated"`
	}
	ids := make([]string, 150)
	for i := range ids {
		ids[i] = fmt.Sprintf("agt_%d\u0000", i)
	}
	rec := client.raw(t, http.MethodPost, "/api/v1/agents/batch-delete", token, nil, map[string]any{"ids": ids})
	var many refusal
	if err := json.Unmarshal(rec.Body.Bytes(), &many); rec.Code != http.StatusBadRequest || err != nil || len(many.Fields) != maxReportedFields || many.Truncated == nil || !*many.Truncated {
		t.Fatalf("150 failing ids: expected 400 listing %d and fields_truncated, got %d: %.300s", maxReportedFields, rec.Code, rec.Body.String())
	}
	listed := map[string]bool{}
	for _, field := range many.Fields {
		listed[field.Path] = true
	}
	for i := range maxReportedFields {
		if !listed[fmt.Sprintf("/ids/%d", i)] {
			t.Errorf("150 failing ids: expected the first %d listed, /ids/%d is not", maxReportedFields, i)
		}
	}

	contract, err := contractFor(http.MethodPost, "/api/v1/alert-rules")
	if err != nil {
		t.Fatal(err)
	}
	rule := minimalValue(t, contract.body).(map[string]any)
	for i := range 5 {
		rule[strings.Repeat("n", 4000)+strconv.Itoa(i)] = "\u0000"
	}
	rec = client.raw(t, http.MethodPost, "/api/v1/alert-rules", token, nil, rule)
	var long refusal
	if err := json.Unmarshal(rec.Body.Bytes(), &long); rec.Code != http.StatusBadRequest || err != nil || len(long.Fields) != 4 || long.Truncated == nil || !*long.Truncated {
		t.Fatalf("5 failing members of 4,001-byte pointers: expected 400 listing the 4 that fit 16 KiB and fields_truncated, got %d: %.300s", rec.Code, rec.Body.String())
	}
	rec = client.raw(t, http.MethodPost, "/api/v1/agents/batch-delete", token, nil, map[string]any{"ids": ids[:3]})
	if strings.Contains(rec.Body.String(), "fields_truncated") {
		t.Fatalf("3 failing ids: expected every one listed and no fields_truncated, got %s", rec.Body.String())
	}
}

// Every member a request breaks is reported, whichever check finds it: the
// text a store can hold, then the contract. A member broken several ways is
// reported once, by the first check that finds it and, within a check, by
// its most basic failure.
func TestEveryBrokenMemberIsReportedOnce(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	for _, tc := range []struct {
		name, method, target, body string
		want                       []any
	}{
		{"stored text and the contract, in one body", http.MethodPatch, "/api/v1/applications/app_default",
			`{"name":"\u0000` + strings.Repeat("a", 80) + ` ","description":5}`, []any{
				map[string]any{"path": "/description", "code": "invalid_type", "message": "must be a string"},
				map[string]any{"path": "/name", "code": "invalid_format", "message": "must be UTF-8 text without NUL characters"},
			}},
		{"too long before the wrong format", http.MethodPatch, "/api/v1/applications/app_default",
			`{"name":"` + strings.Repeat("a", 80) + ` "}`, []any{
				map[string]any{"path": "/name", "code": "too_long", "message": "must be at most 80 characters"},
			}},
		{"stored text and the contract, in a query", http.MethodGet, "/api/v1/events?q=%00&limit=0&from=yesterday", "", []any{
			map[string]any{"path": "/from", "code": "invalid_format", "message": "must be an RFC 3339 date-time"},
			map[string]any{"path": "/limit", "code": "out_of_range", "message": "must be at least 1"},
			map[string]any{"path": "/q", "code": "invalid_format", "message": "must be UTF-8 text without NUL characters"},
		}},
	} {
		rec := client.rawBody(t, tc.method, tc.target, token, nil, tc.body)
		var answer map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusBadRequest || err != nil || !reflect.DeepEqual(answer["fields"], tc.want) {
			t.Errorf("%s: expected 400 with fields %v, got %d: %s", tc.name, tc.want, rec.Code, rec.Body.String())
		}
	}
}

// A body is read only as the JSON it is declared to be, on every operation
// that declares one, all 41: one declared otherwise, or not at all, is
// refused 415 before a byte of it is read, after the caller is
// authenticated; application/json with no charset or charset utf-8, in
// any case, is read, and a request without a body is answered as missing
// one, not as undeclared.
func TestEveryBodyMustBeDeclaredJSON(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "declared")
	unsupported := map[string]any{"error": "unsupported_media_type", "message": "Request body must be declared application/json."}
	bodies := 0
	for pattern, item := range spec.Paths.Map() {
		for method := range item.Operations() {
			contract, err := contractFor(method, pattern)
			if err != nil {
				t.Fatal(err)
			}
			if contract.body == nil {
				continue
			}
			bodies++
			op := operations[contract.operation]
			target, headers := strings.Replace(pattern, "{agentID}", agentID, 1), defaultAppHeaders()
			for _, parameter := range contract.parameters {
				if parameter.Value.In == openapi3.ParameterInPath {
					target = strings.Replace(target, "{"+parameter.Value.Name+"}", strings.Trim(string(mustJSON(t, minimalValue(t, parameter.Value.Schema.Value))), `"`), 1)
				}
			}
			if op.principal != principalAgent {
				headers = authHeaders(token)
			}
			send := func(contentType string, credentials map[string]string) (*httptest.ResponseRecorder, int) {
				body := &spaces{size: 64}
				request := httptest.NewRequest(method, target, body)
				if contentType != "" {
					request.Header.Set("Content-Type", contentType)
				}
				for key, value := range credentials {
					request.Header.Set(key, value)
				}
				rec := httptest.NewRecorder()
				client.handler.ServeHTTP(rec, request)
				return rec, body.read
			}
			for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded", "application/json; charset=latin1", "application/jsonx"} {
				rec, read := send(contentType, headers)
				var answer map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusUnsupportedMediaType || err != nil || !reflect.DeepEqual(answer, unsupported) || read != 0 {
					t.Errorf("%s with %q: expected 415 %v before reading, got %d after reading %d bytes: %s", contract.operation, contentType, unsupported, rec.Code, read, rec.Body.String())
				}
			}
			for _, contentType := range []string{"application/json", "Application/JSON; charset=UTF-8"} {
				if rec, read := send(contentType, headers); rec.Code == http.StatusUnsupportedMediaType || read == 0 {
					t.Errorf("%s with %q: expected the body read, got %d after reading %d bytes: %s", contract.operation, contentType, rec.Code, read, rec.Body.String())
				}
			}
			if op.principal != principalPublic {
				if rec, read := send("text/plain", nil); rec.Code != http.StatusUnauthorized || read != 0 {
					t.Errorf("%s without credentials: expected 401 before the declaration is checked, got %d after reading %d bytes", contract.operation, rec.Code, read)
				}
			}
		}
	}
	if bodies != 41 {
		t.Errorf("expected the 41 bodies the contract declares, found %d", bodies)
	}
	rec := httptest.NewRecorder()
	client.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil))
	assertErrorBody(t, rec, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Request body is required."})
}

// The query a handler receives is the one the edge read: each declared
// parameter's value as given; a repeated parameter that is not an exploded
// array, a value not percent-encoded correctly or holding a semicolon, and
// a lone empty value the contract refuses never reach the handler;
// undeclared parameters are ignored, however they are written.
func TestTheHandlerReceivesTheQueryTheEdgeRead(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	from, to := "2026-05-01T00:00:00Z", "2026-05-02T00:00:00Z"
	for _, tc := range []struct {
		query string
		check func(generated.ListEventsParams) bool
	}{
		{"from=" + from, func(p generated.ListEventsParams) bool { return p.From != nil && p.From.Format(time.RFC3339) == from }},
		{"from=" + from + "&to=" + to + "&unknown=%zz&unknown=1;2", func(p generated.ListEventsParams) bool {
			return p.From.Format(time.RFC3339) == from && p.To.Format(time.RFC3339) == to
		}},
		{"severity=high&severity=low", func(p generated.ListEventsParams) bool {
			return p.Severity != nil && fmt.Sprint(*p.Severity) == "[high low]"
		}},
	} {
		rec := client.raw(t, http.MethodGet, "/api/v1/events?"+tc.query, token, nil, nil)
		requests := dispatched.take("ListEvents")
		if len(requests) != 1 || !tc.check(requests[0].(generated.ListEventsRequestObject).Params) {
			t.Errorf("%s: expected the handler to receive the values given, got %d requests (%d: %s)", tc.query, len(requests), rec.Code, rec.Body.String())
		}
	}
	for _, tc := range []struct {
		query string
		field map[string]any
	}{
		{"from=&from=" + from, map[string]any{"path": "/from", "code": "invalid", "message": "must be given once"}},
		{"from=" + from + "&from=" + to, map[string]any{"path": "/from", "code": "invalid", "message": "must be given once"}},
		{"to=" + to + "&to=", map[string]any{"path": "/to", "code": "invalid", "message": "must be given once"}},
		{"q=%zz", map[string]any{"path": "/q", "code": "invalid_format", "message": "must be correctly percent-encoded"}},
		{"limit=5;x", map[string]any{"path": "/limit", "code": "invalid_format", "message": "must be correctly percent-encoded"}},
		{"from=", map[string]any{"path": "/from", "code": "invalid_format", "message": "must be an RFC 3339 date-time"}},
	} {
		rec := client.raw(t, http.MethodGet, "/api/v1/events?"+tc.query, token, nil, nil)
		var answer struct {
			Fields []map[string]any `json:"fields"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		if rec.Code != http.StatusBadRequest || len(answer.Fields) != 1 || !reflect.DeepEqual(answer.Fields[0], tc.field) {
			t.Errorf("%s: expected 400 with only %v, got %d: %s", tc.query, tc.field, rec.Code, rec.Body.String())
		}
		if requests := dispatched.take("ListEvents"); len(requests) != 0 {
			t.Errorf("%s: expected the handler not reached, it received %v", tc.query, requests)
		}
	}
}

// A path parameter escaped more than it needs to be is read the same,
// unescaped once, through either accessor a later reader may use.
func TestBothPathAccessorsReadTheCanonicalParameter(t *testing.T) {
	router := chi.NewRouter()
	var viaChi, viaRequest string
	router.With(canonicalPath).Get("/items/{itemID}", func(_ http.ResponseWriter, r *http.Request) {
		viaChi, viaRequest = chi.URLParam(r, "itemID"), r.PathValue("itemID")
	})
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/items/a%2Fb%20c", nil))
	if viaChi != "a/b c" || viaRequest != "a/b c" {
		t.Fatalf("expected both accessors to read %q, got chi.URLParam %q and Request.PathValue %q", "a/b c", viaChi, viaRequest)
	}
}

// Requests the contract allows at its edges reach their handlers with the
// values given: a listed enum value, a limit at its maximum, an RFC 3339
// date-time with fractional seconds and an offset, and a condition value
// that holds a single &.
func TestRequestsAtTheContractsEdgesReachTheirHandlers(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	alertRule := map[string]any{"enabled": true, "name": "r", "event_type": "attack", "severity": "high", "target": "https://example.test/hook",
		"conditions": []any{map[string]any{"field": "hook", "operator": "contains", "value": "a&b&"}}}
	for _, tc := range []struct {
		name, method, target string
		body                 any
		operation, bound     string
		read                 func(any) any
	}{
		{"a listed delivery status", http.MethodGet, "/api/v1/alert-deliveries?status=delivered", nil, "ListAlertDeliveries", `"delivered"`,
			func(request any) any { return request.(generated.ListAlertDeliveriesRequestObject).Params.Status }},
		{"a listed severity", http.MethodGet, "/api/v1/dependencies?min_severity=high", nil, "ListDependencies", `"high"`,
			func(request any) any { return request.(generated.ListDependenciesRequestObject).Params.MinSeverity }},
		{"a limit at its maximum", http.MethodGet, "/api/v1/agents?limit=500", nil, "ListAgents", `500`,
			func(request any) any { return request.(generated.ListAgentsRequestObject).Params.Limit }},
		{"an RFC 3339 date-time", http.MethodGet, "/api/v1/events?from=2026-05-01T00:00:00.5%2B09:00", nil, "ListEvents", `"2026-05-01T00:00:00.5+09:00"`,
			func(request any) any { return request.(generated.ListEventsRequestObject).Params.From }},
		{"a single & in a condition value", http.MethodPost, "/api/v1/alert-rules", alertRule, "CreateAlertRule", `"a\u0026b\u0026"`,
			func(request any) any {
				return request.(generated.CreateAlertRuleRequestObject).Body.Conditions[0].Value
			}},
	} {
		rec := client.raw(t, tc.method, tc.target, token, nil, tc.body)
		requests := dispatched.take(tc.operation)
		if len(requests) != 1 {
			t.Errorf("%s: expected its handler reached once, %d times, answering %d: %s", tc.name, len(requests), rec.Code, rec.Body.String())
			continue
		}
		if bound := string(mustJSON(t, tc.read(requests[0]))); bound != tc.bound {
			t.Errorf("%s: expected the handler to receive %s, got %s", tc.name, tc.bound, bound)
		}
	}
}
