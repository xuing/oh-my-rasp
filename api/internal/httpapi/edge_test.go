package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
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
// whether its length is declared or it is chunked, and the smallest request
// its contract allows, padded to its bytes, reaches its handler either way;
// a document with one value too many, or nested one level too deep, is
// refused once, without the rest of it parsed.
func TestEveryDeclaredBodyIsBounded(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "bounded")
	dispatched.take("Login")
	dispatched.take("RegisterAgent")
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
			// An environment's scope is found from the environment, so its
			// operations name one that exists.
			existing := map[string]string{"appID": "app_default", "envID": "env_default"}
			for _, parameter := range contract.parameters {
				if parameter.Value.In == openapi3.ParameterInPath {
					text := strings.Trim(string(mustJSON(t, minimalValue(t, parameter.Value.Schema.Value))), `"`)
					if id, ok := existing[parameter.Value.Name]; ok && strings.Contains(pattern, "{envID}") {
						text = id
					}
					target = strings.Replace(target, "{"+parameter.Value.Name+"}", text, 1)
				}
			}
			if op.principal != principalAgent {
				headers = authHeaders(token)
			}
			budget := contract.limits
			padded := func(document string, size int64) []byte {
				return append([]byte(document), bytes.Repeat([]byte(" "), int(size)-len(document))...)
			}
			smallest := string(mustJSON(t, minimalValue(t, contract.body)))
			for _, tc := range []struct {
				name    string
				body    []byte
				chunked bool
				want    map[string]any
			}{
				{"over its bytes, declared", padded(`{}`, budget.Bytes+1), false, refusal("Request body exceeds the maximum size.")},
				{"over its bytes, chunked", padded(`{}`, budget.Bytes+1), true, refusal("Request body exceeds the maximum size.")},
				{"the smallest request at its bytes, declared", padded(smallest, budget.Bytes), false, nil},
				{"the smallest request at its bytes, chunked", padded(smallest, budget.Bytes), true, nil},
				{"one value too many", []byte(`{"x":[` + strings.Repeat("0,", budget.Values-2) + `0]}`), false, refusal("Request body holds more JSON values than this operation takes.")},
				{"one level too deep", []byte(`{"x":` + strings.Repeat("[", budget.Depth) + `0` + strings.Repeat("]", budget.Depth) + `}`), false, refusal("Request body nests deeper than this operation takes.")},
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
				reached := len(dispatched.take(contract.operation))
				if tc.want != nil {
					var got map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusBadRequest || err != nil || !reflect.DeepEqual(got, tc.want) || reached != 0 {
						t.Errorf("%s %s: expected 400 %v before its handler, got %d after reaching it %d times: %s", contract.operation, tc.name, tc.want, rec.Code, reached, rec.Body.String())
					}
				} else if reached != 1 {
					t.Errorf("%s %s: expected its handler reached once, %d times, answering %d: %s", contract.operation, tc.name, reached, rec.Code, rec.Body.String())
				}
			}
		}
	}
	if bodies != 41 {
		t.Errorf("expected the 41 bodies the contract declares, found %d", bodies)
	}
}

// A body sent chunked over a real connection, its length unknown until it
// ends, is read within its budget and refused past it: a sign-in, the
// smallest class, and an event batch, the largest.
func TestAChunkedBodyIsBoundedOnTheWire(t *testing.T) {
	client := newTestClient(t)
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "chunked")
	server := httptest.NewServer(client.handler)
	defer server.Close()
	send := func(path string, headers map[string]string, document string, size int) (*http.Response, map[string]any) {
		body := io.MultiReader(strings.NewReader(document), strings.NewReader(strings.Repeat(" ", size-len(document))))
		request, err := http.NewRequest(http.MethodPost, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		for key, value := range headers {
			request.Header.Set(key, value)
		}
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
	tooLarge := map[string]any{"error": "batch_too_large", "message": "Request body exceeds the maximum size."}
	for _, tc := range []struct {
		name, path string
		headers    map[string]string
		document   string
		budget     int
		accepted   int
	}{
		{"sign-in", "/api/v1/auth/login", nil, `{"email":"admin@ohmyrasp.local","password":"change-me"}`, 8 << 10, http.StatusOK},
		{"event batch", "/api/v1/events/batch", defaultAppHeaders(), `{"application_id":"app_default","environment_id":"env_default","agent_id":"` + agentID + `","events":[{"type":"attack","hook":"sql","severity":"high","message":"chunked"}]}`, 2 << 20, http.StatusAccepted},
	} {
		if response, answer := send(tc.path, tc.headers, tc.document, tc.budget); response.StatusCode != tc.accepted {
			t.Errorf("%s chunked at its budget of %d bytes: expected %d, got %d: %v", tc.name, tc.budget, tc.accepted, response.StatusCode, answer)
		}
		if response, answer := send(tc.path, tc.headers, tc.document, tc.budget+1); response.StatusCode != http.StatusBadRequest || !reflect.DeepEqual(answer, tooLarge) {
			t.Errorf("%s chunked one byte over its budget: expected 400 %v, got %d: %v", tc.name, tooLarge, response.StatusCode, answer)
		}
	}
}

// Over a real connection, a request refused before its body is read is
// answered before the client sends a byte of the body, on a connection the
// server then closes without waiting for the client to send it or to
// leave: one over its limit, one that does not authenticate, one not
// declared JSON and one that is not JSON. A request whose body is read
// keeps its connection, which serves the next, and a client that leaves
// while its body is read gives its room back.
func TestARequestRefusedOrLeftEarlyHoldsNoRoom(t *testing.T) {
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	listener := httptest.NewServer(server.Routes())
	t.Cleanup(listener.Close)
	dial := func(head string) (net.Conn, *bufio.Reader) {
		conn, err := net.Dial("tcp", listener.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		// Closed before the listener, which waits for the request on every
		// connection to end, so a failure does not wait for the server.
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := io.WriteString(conn, head); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		return conn, bufio.NewReader(conn)
	}
	for _, tc := range []struct {
		name, head string
		want       int
	}{
		{"over its budget", "POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: 8193\r\n\r\n", http.StatusBadRequest},
		{"without credentials", "POST /api/v1/policies/validate HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n", http.StatusUnauthorized},
		{"not declared JSON", "POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n", http.StatusUnsupportedMediaType},
		{"not JSON", "POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{]", http.StatusBadRequest},
		{"chunked and not JSON", "POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{]\r\n", http.StatusBadRequest},
	} {
		conn, reader := dial(tc.head)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("%s: expected an answer before any of the body was sent, got %v", tc.name, err)
		}
		if response.StatusCode != tc.want || !response.Close {
			t.Errorf("%s: expected %d on a connection that closes, got %d, closing: %v", tc.name, tc.want, response.StatusCode, response.Close)
		}
		// The client stays, having sent none of its body: the server ends
		// the connection itself, and does not wait to read what it refused.
		if _, err := io.Copy(io.Discard, reader); err != nil {
			t.Errorf("%s: expected the server to close the connection of a client that stays, got %v", tc.name, err)
		}
		conn.Close()
	}
	credentials := `{"email":"admin@ohmyrasp.local","password":"change-me"}`
	signIn := fmt.Sprintf("POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(credentials), credentials)
	conn, reader := dial(signIn)
	for _, request := range []string{"a sign-in read whole", "a second on its connection"} {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("%s: %v", request, err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || response.Close {
			t.Errorf("%s: expected 200 on a connection kept, got %d, closing: %v", request, response.StatusCode, response.Close)
		}
		if _, err := io.WriteString(conn, signIn); err != nil {
			t.Fatalf("%s: expected its connection kept for the next request, got %v", request, err)
		}
	}
	conn.Close()

	leaving, _ := dial("POST /api/v1/auth/login HTTP/1.1\r\nHost: control\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"email\":")
	for deadline := time.Now().Add(5 * time.Second); server.bodies.held.Load() != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("expected the request admitted while its body is read")
		}
	}
	leaving.Close()
	for deadline := time.Now().Add(5 * time.Second); !holdsNoBodies(server); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("expected the room of a request whose client left given back")
		}
	}
}

// A JSON body is read as exactly one document, once, into the value its
// handler takes: data after the document, a member given twice, raw bytes
// that are not UTF-8, half a surrogate pair and an escaped NUL are refused
// at the member's pointer. A member the contract does not name is read
// past, whatever it holds: nothing is kept of it.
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
	ruleTest := func(attributes string) string {
		return `{"rule":{"name":"r","hook":"sql","expression":"x"},"event":{"type":"attack","hook":"sql","attributes":` + attributes + `}}`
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
		{"a NUL in a member name", "/api/v1/policies/test", authHeaders(token), ruleTest(`{"a\u0000b":1}`), fields("invalid_format", "invalid_request", "/event/attributes/a\x00b", unstorable)},
		{"a pointer that needs escaping", "/api/v1/policies/test", authHeaders(token), ruleTest(`{"a/b~c":"x\u0000"}`), fields("invalid_format", "invalid_request", "/event/attributes/a~1b~0c", unstorable)},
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

	// A member the contract does not name is not the request's: whatever
	// it holds, the request is read without it.
	rec := client.rawBody(t, http.MethodPost, "/api/v1/agents/batch-delete", token, nil, `{"ids":["agt_missing"],"not named":{"a\u0000":["\ud800",1e999],"a\u0000":{}}}`)
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("expected a member the contract does not name read past, got %d: %s", rec.Code, rec.Body.String())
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
// would take a decoy: over the body as sent, "Email" after the exact member;
// over the document the binder is handed, whose keys are sorted, "emaİl",
// which strings.ToLower makes "email" (Go's own decoder does not fold
// U+0130); "EMAIL" sorts before "email" and is sent before it.
func TestSignInThrottleCountsTheAccountSignInChecks(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	for i := range defaultLoginMaxFailures {
		decoy := "decoy-" + string(rune('a'+i))
		body := `{"EMAIL":"` + decoy + `-before@example.test","email":"admin@ohmyrasp.local","Email":"` + decoy + `-sent-after@example.test","emaİl":"` + decoy + `-after@example.test","password":"wrong-password"}`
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
// gives back its room among the bodies held.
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
		t.Fatal("expected the trickling body's room given back")
	}
}

// The room the server publishes for the requests with a body it holds at
// once.
const admissionPool = 128 << 20

// signInCharge is what a sign-in whose body declares length bytes (-1 for
// none declared) is charged when it is admitted: what reading it can cost.
func signInCharge(t testing.TB, length int64) int64 {
	t.Helper()
	return bodyPlan(t, "Login").Cost(length)
}

// holdsNoBodies reports whether the whole admission pool is free: every
// request the server admitted has given its room back.
func holdsNoBodies(s *Server) bool {
	if !s.bodies.room.TryAcquire(admissionPool) {
		return false
	}
	s.bodies.room.Release(admissionPool)
	return true
}

// panickingBody panics when it is read.
type panickingBody struct{}

func (panickingBody) Read([]byte) (int, error) { panic("the body broke") }

// A request that panics while the server holds its body gives its share of
// the admission pool back, whether it panics as the body is read and
// normalized or in the handler that receives it: the share is given back
// by whoever took it, however the request ends.
func TestAPanicWhileABodyIsHeldGivesItsShareBack(t *testing.T) {
	for _, tc := range []struct {
		name   string
		store  control.Store
		body   io.Reader
		length int64
	}{
		{"as the body is read", testMemoryStore(time.Now), panickingBody{}, 64},
		{"in the handler", panickingSignIn{testMemoryStore(time.Now)}, strings.NewReader(`{"email":"admin@ohmyrasp.local","password":"change-me"}`), 55},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := NewServer(tc.store, discardLogger())
			request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", tc.body)
			request.ContentLength = tc.length
			request.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Routes().ServeHTTP(rec, request)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("expected the recovered panic answered 500, got %d: %s", rec.Code, rec.Body.String())
			}
			if !holdsNoBodies(server) {
				t.Fatal("expected the panicking request's share of the admission pool given back")
			}
		})
	}
}

// panickingSignIn is a store whose sign-in panics.
type panickingSignIn struct{ control.Store }

func (panickingSignIn) Login(context.Context, string, string) (control.Session, control.User, error) {
	panic("the store broke")
}

// A body that could cost more than the room would wait for room that
// cannot come, so the server does not start with one: every operation's
// costliest body, chunked to its whole limit, is charged less.
func TestTheCostliestBodyFitsTheRoom(t *testing.T) {
	costliest := int64(0)
	for name := range operations {
		if body, err := bodyType(name); err != nil || body == nil {
			continue
		}
		costliest = max(costliest, bodyPlan(t, name).Cost(-1))
	}
	if costliest == 0 || costliest > admissionPool {
		t.Fatalf("the costliest body is charged %d bytes of a room of %d", costliest, admissionPool)
	}
	t.Logf("the costliest body is charged %d bytes of a room of %d", costliest, admissionPool)
}

// Request bodies wait for room among the bodies the server holds, each
// charged for its declared length or, chunked, for its operation's whole
// limit (8 KiB to sign in). One that finds no room within
// bodyAdmissionWait is refused as a rate limit.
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
	held := admissionPool - signInCharge(t, int64(len(credentials)))
	if !server.bodies.room.TryAcquire(held) {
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
	server.bodies.room.Release(held)
	held = admissionPool - signInCharge(t, -1)
	if !server.bodies.room.TryAcquire(held) {
		t.Fatal("expected the server to hold no bodies")
	}
	if rec := signIn(true); rec.Code != http.StatusOK {
		t.Fatalf("expected a chunked body read once there is room for its budget, got %d: %s", rec.Code, rec.Body.String())
	}
	server.bodies.room.Release(held)
}

// gatedBody sends nothing until open is closed, then text. reading is
// closed when the server first reads it.
type gatedBody struct {
	reading chan struct{}
	open    <-chan struct{}
	once    sync.Once
	text    *strings.Reader
}

func newGatedBody(text string, open <-chan struct{}) *gatedBody {
	return &gatedBody{reading: make(chan struct{}), open: open, text: strings.NewReader(text)}
}

func (b *gatedBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.reading) })
	<-b.open
	return b.text.Read(p)
}

// Every request the server admits to hold a body is charged what reading it
// can cost, so the room holds only so many requests whose bodies are 2
// bytes, and the next waits. At most 512 requests wait; the next is refused
// at once, as a rate limit. A waiter that gives up leaves its place, and a
// body over its limit or not declared JSON is refused without waiting.
// Every request admitted gives its room back, and every waiter is served.
// /metrics reports each: what is held and waiting, the most of either, and
// the requests admitted and refused.
func TestEachRequestIsChargedAndItsWaitersBounded(t *testing.T) {
	defer func(wait time.Duration) { bodyAdmissionWait = wait }(bodyAdmissionWait)
	bodyAdmissionWait = time.Minute
	server := NewServer(testMemoryStore(time.Now), discardLogger()).WithMetricsToken("scrape-secret")
	handler := server.Routes()
	admission := func(want map[string]float64) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		request.Header.Set("Authorization", "Bearer scrape-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, request)
		got := map[string]float64{}
		for _, line := range strings.Split(rec.Body.String(), "\n") {
			if series, value, ok := strings.Cut(line, " "); ok && strings.HasPrefix(series, "ohmyrasp_request_bodies_") {
				number, err := strconv.ParseFloat(value, 64)
				if err != nil {
					t.Fatalf("/metrics: %s: %v", line, err)
				}
				got[series] = number
			}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("expected /metrics to report the admission as %v, got %v", want, got)
		}
	}
	holders := int(admissionPool / signInCharge(t, 2))
	held := int64(holders) * signInCharge(t, 2)
	if holders < 1000 {
		t.Fatalf("the room holds only %d of the smallest requests", holders)
	}
	open := make(chan struct{})
	post := func(ctx context.Context, contentType string, length int64, body io.Reader) <-chan *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/auth/login", body)
		request.ContentLength = length
		request.Header.Set("Content-Type", contentType)
		answer := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, request)
			answer <- rec
		}()
		return answer
	}
	waiting := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); len(server.bodies.waiters) != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("expected %d requests waiting, found %d", n, len(server.bodies.waiters))
			}
		}
	}
	promptly := func(answer <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		t.Helper()
		select {
		case rec := <-answer:
			return rec
		case <-time.After(10 * time.Second):
			t.Fatal("expected an answer without waiting for room")
			return nil
		}
	}

	var served []<-chan *httptest.ResponseRecorder
	for range holders {
		body := newGatedBody(`{}`, open)
		served = append(served, post(t.Context(), "application/json", 2, body))
		<-body.reading
	}
	first := newGatedBody(`{}`, open)
	served = append(served, post(t.Context(), "application/json", 2, first))
	waiting(1)
	for range 510 {
		served = append(served, post(t.Context(), "application/json", 2, newGatedBody(`{}`, open)))
	}
	leaving, leave := context.WithCancel(t.Context())
	gaveUp := post(leaving, "application/json", 2, newGatedBody(`{}`, open))
	waiting(512)

	rec := promptly(post(t.Context(), "application/json", 2, newGatedBody(`{}`, open)))
	assertErrorBody(t, rec, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "message": "The server is busy with other requests. Try again shortly."})
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("expected Retry-After 1, got %q", got)
	}
	admission(map[string]float64{
		"ohmyrasp_request_bodies_room_bytes":                     128 << 20,
		"ohmyrasp_request_bodies_held":                           float64(holders),
		"ohmyrasp_request_bodies_held_bytes":                     float64(held),
		"ohmyrasp_request_bodies_waiting":                        512,
		"ohmyrasp_request_bodies_held_max":                       float64(holders),
		"ohmyrasp_request_bodies_held_bytes_max":                 float64(held),
		"ohmyrasp_request_bodies_waiting_max":                    512,
		"ohmyrasp_request_bodies_admitted_total":                 float64(holders),
		`ohmyrasp_request_bodies_refused_total{reason="full"}`:   1,
		`ohmyrasp_request_bodies_refused_total{reason="waited"}`: 0,
	})
	rec = promptly(post(t.Context(), "application/json", 8<<10+1, newGatedBody(`{}`, open)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"batch_too_large"`) {
		t.Fatalf("expected a body over its budget refused without waiting, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = promptly(post(t.Context(), "text/plain", 2, newGatedBody(`{}`, open)))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected a body not declared JSON refused without waiting, got %d: %s", rec.Code, rec.Body.String())
	}

	leave()
	if rec := promptly(gaveUp); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected the waiter that gave up answered 429, got %d: %s", rec.Code, rec.Body.String())
	}
	waiting(511)
	served = append(served, post(t.Context(), "application/json", 2, newGatedBody(`{}`, open)))
	waiting(512)
	select {
	case <-first.reading:
		t.Fatal("expected the first waiter to wait for room")
	default:
	}

	close(open)
	for _, answer := range served {
		if rec := <-answer; rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"/email"`) {
			t.Fatalf("expected every request held or waiting served, its empty sign-in refused, got %d: %s", rec.Code, rec.Body.String())
		}
	}
	if !holdsNoBodies(server) || len(server.bodies.waiters) != 0 {
		t.Fatal("expected every request's room given back and none waiting")
	}
	admission(map[string]float64{
		"ohmyrasp_request_bodies_room_bytes":                     128 << 20,
		"ohmyrasp_request_bodies_held":                           0,
		"ohmyrasp_request_bodies_held_bytes":                     0,
		"ohmyrasp_request_bodies_waiting":                        0,
		"ohmyrasp_request_bodies_held_max":                       float64(holders),
		"ohmyrasp_request_bodies_held_bytes_max":                 float64(held),
		"ohmyrasp_request_bodies_waiting_max":                    512,
		"ohmyrasp_request_bodies_admitted_total":                 float64(len(served)),
		`ohmyrasp_request_bodies_refused_total{reason="full"}`:   1,
		`ohmyrasp_request_bodies_refused_total{reason="waited"}`: 1,
	})
}

// A refusal lists the failing members up to the bounds the contract
// publishes, 100 members and 16 KiB of pointer text, and says
// (fields_truncated) exactly when a failing member is not listed: not when
// a listed member fails a second check. A request whose only failure is
// one no refusal can list, its pointer longer than 16 KiB, is refused all
// the same, saying it lists only some, and never reaches its handler.
func TestARefusalSaysWhenItListsOnlySomeMembers(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	failingIDs := func(n int) map[string]any {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("agt_%d\u0000", i)
		}
		return map[string]any{"ids": ids}
	}
	actions := make([]any, 100)
	for i := range actions {
		actions[i] = map[string]any{"name": fmt.Sprintf("r%d", i), "hook": "sql", "expression": "x", "action": "block\u0000"}
	}
	for _, tc := range []struct {
		name, target string
		body         any
		listed       []string
		truncated    bool
	}{
		{"exactly 100 failing members", "/api/v1/agents/batch-delete", failingIDs(100), pointers("/ids/%d", 100), false},
		{"101 failing members", "/api/v1/agents/batch-delete", failingIDs(101), pointers("/ids/%d", 100), true},
		{"150 failing members", "/api/v1/agents/batch-delete", failingIDs(150), pointers("/ids/%d", 100), true},
		{"100 members each failing twice", "/api/v1/policies/validate", map[string]any{"rules": actions}, pointers("/rules/%d/action", 100), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := client.raw(t, http.MethodPost, tc.target, token, nil, tc.body)
			assertRefusalLists(t, rec, "invalid_request", tc.listed, tc.truncated)
		})
	}
	// Only an agent's event carries members of any name in a body large
	// enough for pointers this long; its refusal is the same list, in the
	// frozen agent contract's envelope.
	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "refusals")
	event := func(attributes string) string {
		return `{"application_id":"app_default","environment_id":"env_default","agent_id":"` + agentID + `","severity":"high","message":"m","attributes":{` + attributes + `}}`
	}
	member := func(letter string) string { return `"` + strings.Repeat(letter, 4000) + `":"\u0000"` }
	listed := func(letters ...string) []string {
		pointers := []string{}
		for _, letter := range letters {
			pointers = append(pointers, "/attributes/"+strings.Repeat(letter, 4000))
		}
		return pointers
	}
	longName := strings.Repeat("n", 16<<10)
	for _, tc := range []struct {
		name, attributes string
		listed           []string
	}{
		{"pointers past 16 KiB of text", member("a") + "," + member("b") + "," + member("c") + "," + member("d") + "," + member("e"), listed("a", "b", "c", "d")},
		{"the only failure's pointer too long to list", `"` + longName + `":"\u0000"`, nil},
		{"a failure under a pointer too long to list", `"` + longName + `":{"deep":["\u0000"]}`, nil},
		{"a later failure's pointer too long to list", `"a":"\u0000","` + longName + `":"\u0000"`, []string{"/attributes/a"}},
		{"a member given twice, its pointer too long to list", `"` + longName + `":1,"` + longName + `":2`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := client.rawBody(t, http.MethodPost, "/api/v1/events/attack", "", defaultAppHeaders(), event(tc.attributes))
			assertRefusalLists(t, rec, "invalid_json", tc.listed, true)
		})
	}
	for _, operation := range []string{"DeleteAgents", "ValidatePolicyRules", "IngestAttackEvent"} {
		if requests := dispatched.take(operation); len(requests) != 0 {
			t.Errorf("expected no refused request to reach %s, %d did", operation, len(requests))
		}
	}
}

// A collection or string past the size its contract declares is one
// failure, too_long at its pointer, however much inside it fails too: the
// edge stops checking it there, so validating a body costs at most what
// the contract's declared sizes allow. The review's body, 65,534 empty
// rules where 500 are allowed, each missing three members, is refused with
// that one failure.
func TestACollectionPastItsDeclaredSizeIsOneFailure(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	emptyRules := `{"rules":[` + strings.Repeat(`{},`, 65533) + `{}]}`
	nulIDs := make([]string, 501)
	for i := range nulIDs {
		nulIDs[i] = fmt.Sprintf("agt_%d\u0000", i)
	}
	attributes := map[string]any{}
	for i := range 33 {
		attributes[fmt.Sprintf("a%d", i)] = "\u0000"
	}
	ruleTest := map[string]any{"rule": map[string]any{"name": "r", "hook": "sql", "expression": "x"}, "event": map[string]any{"type": "attack", "hook": "sql", "attributes": attributes}}
	for _, tc := range []struct {
		name, target, body, operation string
		want                          map[string]any
	}{
		{"65,534 empty rules", "/api/v1/policies/validate", emptyRules, "ValidatePolicyRules",
			map[string]any{"path": "/rules", "code": "too_long", "message": "must have at most 500 items"}},
		{"501 ids, each holding a NUL", "/api/v1/agents/batch-delete", string(mustJSON(t, map[string]any{"ids": nulIDs})), "DeleteAgents",
			map[string]any{"path": "/ids", "code": "too_long", "message": "must have at most 500 items"}},
		{"33 attributes, each holding a NUL", "/api/v1/policies/test", string(mustJSON(t, ruleTest)), "TestPolicyRule",
			map[string]any{"path": "/event/attributes", "code": "too_long", "message": "must have at most 32 members"}},
		{"a name of 81 characters, not in its pattern", "/api/v1/applications", `{"name":" ` + strings.Repeat("a", 80) + `"}`, "CreateApplication",
			map[string]any{"path": "/name", "code": "too_long", "message": "must be at most 80 characters"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := client.rawBody(t, http.MethodPost, tc.target, token, nil, tc.body)
			var answer struct {
				Fields    []map[string]any `json:"fields"`
				Truncated bool             `json:"fields_truncated"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusBadRequest || err != nil || len(answer.Fields) != 1 || !reflect.DeepEqual(answer.Fields[0], tc.want) || answer.Truncated {
				t.Fatalf("expected 400 with only %v, got %d: %.400s", tc.want, rec.Code, rec.Body.String())
			}
			if requests := dispatched.take(tc.operation); len(requests) != 0 {
				t.Fatalf("expected the handler not reached, it received %d requests", len(requests))
			}
		})
	}
}

// pointers is format filled with 0 to n-1.
func pointers(format string, n int) []string {
	listed := make([]string, n)
	for i := range listed {
		listed[i] = fmt.Sprintf(format, i)
	}
	return listed
}

// assertRefusalLists asserts that rec refuses its request listing exactly
// the members at pointers, in any order, and saying it lists only some
// exactly when truncated.
func assertRefusalLists(t *testing.T, rec *httptest.ResponseRecorder, envelope string, listed []string, truncated bool) {
	t.Helper()
	var refusal struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Fields  []struct {
			Path string `json:"path"`
		} `json:"fields"`
		Truncated *bool `json:"fields_truncated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &refusal); rec.Code != http.StatusBadRequest || err != nil || refusal.Error != envelope {
		t.Fatalf("expected 400 %s, got %d: %.300s", envelope, rec.Code, rec.Body.String())
	}
	got := []string{}
	for _, field := range refusal.Fields {
		got = append(got, field.Path)
	}
	want := slices.Clone(listed)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("expected the members %.200q listed, got %.200q", want, got)
	}
	if said := refusal.Truncated != nil && *refusal.Truncated; said != truncated {
		t.Errorf("expected fields_truncated %v, got %v", truncated, said)
	}
	if len(refusal.Fields) == 0 && refusal.Message != "The request has invalid members this answer does not list." {
		t.Errorf("expected a refusal listing no member to say so, got %q", refusal.Message)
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

// A body is read only when its request is unambiguous, on every operation
// that declares one, all 41, and only after the caller is authenticated:
// declared JSON once (one declared otherwise, twice or not at all is
// refused 415 before a byte of it is read; application/json with no
// charset or charset utf-8, in any case, is read), and, on an agent
// operation, each credential header given once (one given twice is refused
// as the binder refuses a repeated parameter, before the body is read,
// unless its first value does not authenticate). A request without a body
// is answered as missing one, not as undeclared.
func TestABodyIsReadOnlyWhenItsRequestIsUnambiguous(t *testing.T) {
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
			with := func(credentials map[string]string, contentTypes ...string) http.Header {
				header := http.Header{}
				for _, contentType := range contentTypes {
					header.Add("Content-Type", contentType)
				}
				for key, value := range credentials {
					header.Set(key, value)
				}
				return header
			}
			send := func(header http.Header) (*httptest.ResponseRecorder, int) {
				body := &spaces{size: 64}
				request := httptest.NewRequest(method, target, body)
				request.Header = header
				rec := httptest.NewRecorder()
				client.handler.ServeHTTP(rec, request)
				return rec, body.read
			}
			for _, contentTypes := range [][]string{
				nil, {"text/plain"}, {"application/x-www-form-urlencoded"}, {"application/json; charset=latin1"}, {"application/jsonx"},
				{"application/json-patch+json"}, {"application/json", "text/plain"}, {"application/json", "application/json"},
			} {
				rec, read := send(with(headers, contentTypes...))
				var answer map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusUnsupportedMediaType || err != nil || !reflect.DeepEqual(answer, unsupported) || read != 0 {
					t.Errorf("%s with %q: expected 415 %v before reading, got %d after reading %d bytes: %s", contract.operation, contentTypes, unsupported, rec.Code, read, rec.Body.String())
				}
			}
			for _, contentType := range []string{"application/json", "Application/JSON; charset=UTF-8", `application/json; charset="utf-8"`} {
				if rec, read := send(with(headers, contentType)); rec.Code == http.StatusUnsupportedMediaType || read == 0 {
					t.Errorf("%s with %q: expected the body read, got %d after reading %d bytes: %s", contract.operation, contentType, rec.Code, read, rec.Body.String())
				}
			}
			if op.principal != principalPublic {
				if rec, read := send(with(nil, "text/plain")); rec.Code != http.StatusUnauthorized || read != 0 {
					t.Errorf("%s without credentials: expected 401 before the declaration is checked, got %d after reading %d bytes", contract.operation, rec.Code, read)
				}
			}
			if op.principal == principalAgent {
				for _, name := range []string{"X-OhMyRasp-App-ID", "X-OhMyRasp-App-Secret"} {
					header := with(headers, "application/json")
					header.Add(name, header.Get(name))
					rec, read := send(header)
					want := map[string]any{"error": "invalid_request", "message": name + " must be given once.",
						"fields": []any{map[string]any{"path": "/" + name, "code": "invalid", "message": "must be given once"}}}
					var answer map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusBadRequest || err != nil || !reflect.DeepEqual(answer, want) || read != 0 {
						t.Errorf("%s with %s given twice: expected 400 %v before reading, got %d after reading %d bytes: %s", contract.operation, name, want, rec.Code, read, rec.Body.String())
					}
				}
				header := with(map[string]string{"X-OhMyRasp-App-Secret": "dev-app-secret"}, "application/json")
				header.Add("X-OhMyRasp-App-ID", "app_unknown")
				header.Add("X-OhMyRasp-App-ID", "app_default")
				if rec, read := send(header); rec.Code != http.StatusUnauthorized || read != 0 {
					t.Errorf("%s with its first application id unknown and a second: expected 401 before reading, got %d after reading %d bytes", contract.operation, rec.Code, read)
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
	// Go's query reader reads nothing of a query of more than 10,000
	// pairs; the handler receives what the edge read all the same, and
	// nothing the operation does not declare.
	for _, pairs := range []int{9_999, 10_000, 10_001, 50_000} {
		query := "from=" + from + strings.Repeat("&x=1", pairs-2) + "&to=" + to
		rec := client.raw(t, http.MethodGet, "/api/v1/events?"+query, token, nil, nil)
		requests := dispatched.take("ListEvents")
		if len(requests) != 1 {
			t.Errorf("%d pairs: expected the handler reached once, got %d requests (%d: %.300s)", pairs, len(requests), rec.Code, rec.Body.String())
			continue
		}
		params := requests[0].(generated.ListEventsRequestObject).Params
		if params.From == nil || params.From.Format(time.RFC3339) != from || params.To == nil || params.To.Format(time.RFC3339) != to {
			t.Errorf("%d pairs: expected the handler to receive from %s and to %s, got %v and %v", pairs, from, to, params.From, params.To)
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
		{"from=" + from + strings.Repeat("&from="+to, 10_000), map[string]any{"path": "/from", "code": "invalid", "message": "must be given once"}},
		{strings.Repeat("severity=high&", 7) + "to=" + to, map[string]any{"path": "/severity", "code": "too_long", "message": "must have at most 6 items"}},
		{strings.Repeat("severity=%zz&", 10_000) + "to=" + to, map[string]any{"path": "/severity", "code": "invalid_format", "message": "must be correctly percent-encoded"}},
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

// A rule test's event attributes are any JSON values, which the binder
// binds to any, reading every number in them, at any depth, as a float64.
// One no float64 holds is refused out_of_range at its pointer, as the
// review's request was, never answered 500; one nearer zero than the least
// is 0, and an integer past 2^53 the nearest double. An agent event whose
// attribute no float64 holds is invalid_json, as the frozen agent contract
// answers a body it cannot decode.
func TestANumberBoundToAnyIsADouble(t *testing.T) {
	client, dispatched := newRecordingClient(t, NewServer(testMemoryStore(time.Now), discardLogger()))
	token := client.login(t)
	ruleTest := func(attributes string) string {
		return `{"rule":{"name":"r","hook":"sql","expression":"x"},"event":{"type":"attack","hook":"sql","attributes":` + attributes + `}}`
	}
	outOfRange := "must be between -1.7976931348623157e+308 and 1.7976931348623157e+308"
	for _, tc := range []struct{ attributes, path string }{
		{`{"amount":1e400}`, "/event/attributes/amount"},
		{`{"amount":-1e400}`, "/event/attributes/amount"},
		{`{"amount":{"by":[1,{"x":1e400}]}}`, "/event/attributes/amount/by/1/x"},
	} {
		rec := client.rawBody(t, http.MethodPost, "/api/v1/policies/test", token, nil, ruleTest(tc.attributes))
		want := map[string]any{"path": tc.path, "code": "out_of_range", "message": outOfRange}
		var answer struct {
			Fields []map[string]any `json:"fields"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); rec.Code != http.StatusBadRequest || err != nil || len(answer.Fields) != 1 || !reflect.DeepEqual(answer.Fields[0], want) {
			t.Errorf("%s: expected 400 with only %v, got %d: %s", tc.attributes, want, rec.Code, rec.Body.String())
		}
		if requests := dispatched.take("TestPolicyRule"); len(requests) != 0 {
			t.Errorf("%s: expected the handler not reached, it received %d requests", tc.attributes, len(requests))
		}
	}
	for _, tc := range []struct {
		attributes string
		bound      any
	}{
		{`{"amount":1e-400}`, 0.0},
		{`{"amount":12345678901234567890}`, 12345678901234567890.0},
		{`{"amount":[1.5,{"by":-2}]}`, []any{1.5, map[string]any{"by": -2.0}}},
	} {
		client.rawBody(t, http.MethodPost, "/api/v1/policies/test", token, nil, ruleTest(tc.attributes))
		requests := dispatched.take("TestPolicyRule")
		if len(requests) != 1 {
			t.Errorf("%s: expected the handler reached once, it received %d requests", tc.attributes, len(requests))
			continue
		}
		if got := (*requests[0].(generated.TestPolicyRuleRequestObject).Body.Event.Attributes)["amount"]; !reflect.DeepEqual(got, tc.bound) {
			t.Errorf("%s: expected amount bound as %#v, got %#v", tc.attributes, tc.bound, got)
		}
	}

	agentID := client.registerAgent(t, defaultAppHeaders(), "env_default", "number-host")
	rec := client.rawBody(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), `{"application_id":"app_default","environment_id":"env_default","agent_id":"`+agentID+`","events":[{"type":"attack","hook":"sql","severity":"high","message":"m","attributes":{"amount":1e400}}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_json"`) {
		t.Fatalf("expected an agent attribute no float64 holds answered 400 invalid_json, got %d: %s", rec.Code, rec.Body.String())
	}
}

// A console body's integers reach the handler as the integers they are,
// however the client wrote them (1.0, 1e0, 10e-1), because the handler
// receives the value the edge validated; an integer no int64 holds and a
// number no double holds are refused at their pointers, and a number that
// is not an integer is the wrong type, all before any handler.
func TestIntegersBindAsTheIntegersTheyAre(t *testing.T) {
	server := NewServer(testMemoryStore(time.Now), discardLogger())
	client, dispatched := newRecordingClient(t, server)
	token := client.login(t)
	for _, written := range []string{"1", "1.0", "1e0", "10e-1", "0.001e3"} {
		rec := client.rawBody(t, http.MethodPost, "/api/v1/applications/app_default/secret/rotate", token, nil, `{"expected_secret_version":`+written+`}`)
		requests := dispatched.take("RotateApplicationSecret")
		if len(requests) != 1 || rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s: expected the handler reached once, got %d requests and %d: %s", written, len(requests), rec.Code, rec.Body.String())
		}
		if got := requests[0].(generated.RotateApplicationSecretRequestObject).Body.ExpectedSecretVersion; got != 1 {
			t.Errorf("%s: expected the handler to receive 1, got %d", written, got)
		}
	}
	for _, tc := range []struct {
		target, body string
		field        map[string]any
	}{
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":9223372036854775808}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1e999999999}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1.5}`,
			map[string]any{"path": "/expected_secret_version", "code": "invalid_type", "message": "must be an integer"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1e-999999999}`,
			map[string]any{"path": "/expected_secret_version", "code": "invalid_type", "message": "must be an integer"}},
		// Exponents at the bounds of a machine integer, around digits that
		// would move them past it.
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":1e9223372036854775807}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":10e9223372036854775807}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":-1e9223372036854775807}`,
			map[string]any{"path": "/expected_secret_version", "code": "out_of_range", "message": "must be between -9223372036854775808 and 9223372036854775807"}},
		{"/api/v1/applications/app_default/secret/rotate", `{"expected_secret_version":0.1e-9223372036854775808}`,
			map[string]any{"path": "/expected_secret_version", "code": "invalid_type", "message": "must be an integer"}},
		{"/api/v1/applications/app_default/settings", `{"decision_model":{"block_threshold":1e400}}`,
			map[string]any{"path": "/decision_model/block_threshold", "code": "out_of_range", "message": "must be between -1.7976931348623157e+308 and 1.7976931348623157e+308"}},
	} {
		method := http.MethodPost
		if strings.HasSuffix(tc.target, "/settings") {
			method = http.MethodPatch
		}
		rec := client.rawBody(t, method, tc.target, token, nil, tc.body)
		var answer struct {
			Fields []map[string]any `json:"fields"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		if rec.Code != http.StatusBadRequest || !slices.ContainsFunc(answer.Fields, func(field map[string]any) bool { return reflect.DeepEqual(field, tc.field) }) {
			t.Errorf("%s: expected 400 with %v, got %d: %s", tc.body, tc.field, rec.Code, rec.Body.String())
		}
	}
	if requests := dispatched.take("RotateApplicationSecret"); len(requests) != 0 {
		t.Errorf("expected no refused body to reach the handler, %d did", len(requests))
	}
	if !holdsNoBodies(server) {
		t.Error("expected every refused body's share of the admission pool given back")
	}
}
