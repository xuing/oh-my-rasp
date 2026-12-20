package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/httpapi"
)

// onBothStores runs check against the Postgres store and the memory store,
// each behind its own server, so the edge is seen to answer alike whichever
// store is behind it. Without a Postgres DSN only the memory store runs.
// On Postgres every query the store sends is traced, and none of them, in
// any check, may carry text Postgres cannot hold.
func onBothStores(t *testing.T, check func(t *testing.T, f edgeFixture)) {
	t.Run("postgres", func(t *testing.T) {
		sent := &unstorableSent{}
		store, _ := openTracedStore(t, sent)
		f := newEdgeFixture(t, store)
		f.sent = sent
		check(t, f)
		if texts := sent.take(); len(texts) > 0 {
			t.Errorf("the store sent Postgres text it cannot hold: %v", texts)
		}
	})
	t.Run("memory", func(t *testing.T) {
		check(t, newEdgeFixture(t, must(control.NewMemoryStoreWithSeed(time.Now, control.MemorySeed{
			AdminEmail: "admin@ohmyrasp.local", AdminPassword: integrationAdminPassword, AdminName: "Default Admin",
		}))))
	})
}

type edgeFixture struct {
	handler       http.Handler
	admin         control.Session
	scoped        control.Session
	app           control.Application
	environmentID string
	agentID       string
	sent          *unstorableSent // nil on the memory store
}

// unstorableSent records each piece of text no store can hold
// (control.StorableText) that the store sends Postgres, in any argument of
// any query, with the query it was sent in: it sees what reaches Postgres
// whichever store method sends it, an ownership lookup or a write.
type unstorableSent struct {
	mu    sync.Mutex
	texts []string
}

func (u *unstorableSent) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	documents := map[int]bool{}
	for _, cast := range jsonArgument.FindAllStringSubmatch(data.SQL, -1) {
		documents[must(strconv.Atoi(cast[1]))-1] = true
	}
	for i, arg := range data.Args {
		for _, text := range texts(reflect.ValueOf(arg), documents[i]) {
			if !control.StorableText(text) {
				u.mu.Lock()
				u.texts = append(u.texts, fmt.Sprintf("%q in %.120s", text, strings.Join(strings.Fields(data.SQL), " ")))
				u.mu.Unlock()
			}
		}
	}
	return ctx
}

func (u *unstorableSent) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// take returns what was recorded since it last returned, nothing on the
// memory store.
func (u *unstorableSent) take() []string {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	texts := u.texts
	u.texts = nil
	return texts
}

// jsonArgument is how the store sends a JSON document: as an argument cast
// to jsonb.
var jsonArgument = regexp.MustCompile(`\$(\d+)::jsonb`)

// texts are the strings value holds: itself, what it points to, its
// elements, its keys and values. A JSON document is the text of an argument
// cast to jsonb (document) or a byte slice, since no column holds bytes.
// JSONB refuses a NUL written as an escape as it does a NUL, so a document
// is its text, as sent, and each string and member name in it, as read.
func texts(value reflect.Value, document bool) []string {
	var all []string
	switch value.Kind() {
	case reflect.String:
		all = append(all, value.String())
		var read any
		if document && json.Unmarshal([]byte(value.String()), &read) == nil {
			all = append(all, texts(reflect.ValueOf(read), false)...)
		}
	case reflect.Pointer, reflect.Interface:
		if !value.IsNil() {
			all = texts(value.Elem(), document)
		}
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 {
			return texts(reflect.ValueOf(string(value.Bytes())), true)
		}
		for i := range value.Len() {
			all = append(all, texts(value.Index(i), false)...)
		}
	case reflect.Map:
		for key, element := range value.Seq2() {
			all = append(all, texts(key, false)...)
			all = append(all, texts(element, false)...)
		}
	}
	return all
}

// The tracer is what shows that no check sent Postgres text it cannot hold,
// so it must see such text however the store sends it. The event store
// sends an event's attributes as the text of a JSON document, where a NUL
// is the six characters of its escape: text that can be stored, in a
// document JSONB refuses.
func TestTheTracerReadsAJSONDocumentAsPostgresWill(t *testing.T) {
	for name, tc := range map[string]struct {
		sql    string
		args   []any
		caught int
	}{
		"a NUL escaped in a document sent as text":     {`INSERT INTO e (id, attributes) VALUES ($1, $2::jsonb)`, []any{"evt", `{"request":{"uri":"/x\u0000"}}`}, 1},
		"a NUL escaped in a member name":               {`INSERT INTO e (attributes) VALUES ($1::jsonb)`, []any{`{"a\u0000":[1]}`}, 1},
		"a NUL escaped in a document sent as bytes":    {`INSERT INTO e (attributes) VALUES ($1)`, []any{[]byte(`["\u0000"]`)}, 1},
		"a NUL escaped in a document behind a pointer": {`UPDATE e SET attributes = $1::jsonb`, []any{new(`"\u0000"`)}, 1},
		"bytes that are not UTF-8 in a document":       {`INSERT INTO e (attributes) VALUES ($1::jsonb)`, []any{"{\"a\":\"\xff\"}"}, 1},
		"a NUL in text":                                {`INSERT INTO e (id) VALUES ($1)`, []any{"evt\x00"}, 1},
		"the characters of the escape in text":         {`INSERT INTO e (message, attributes) VALUES ($1, $2::jsonb)`, []any{`{"a":"\u0000"}`, `{}`}, 0},
		"a backslash before u0000 in a document":       {`INSERT INTO e (attributes) VALUES ($1::jsonb)`, []any{`{"a":"\\u0000"}`}, 0},
	} {
		sent := &unstorableSent{}
		sent.TraceQueryStart(t.Context(), nil, pgx.TraceQueryStartData{SQL: tc.sql, Args: tc.args})
		if got := sent.take(); len(got) != tc.caught {
			t.Errorf("%s: expected %d recorded, got %v", name, tc.caught, got)
		}
	}
}

func newEdgeFixture(t *testing.T, store control.Store) edgeFixture {
	t.Helper()
	ctx := t.Context()
	f := edgeFixture{handler: httpapi.NewServer(store, slog.New(slog.NewTextHandler(io.Discard, nil))).Routes()}
	var err error
	if f.admin, _, err = store.Login(ctx, "admin@ohmyrasp.local", integrationAdminPassword); err != nil {
		t.Fatalf("login admin: %v", err)
	}
	if f.app, err = store.CreateApplication(ctx, f.admin.UserID, control.Application{Name: control.NewID("edge")}); err != nil {
		t.Fatalf("create application: %v", err)
	}
	environment, err := store.CreateEnvironment(ctx, f.admin.UserID, f.app.ID, control.Environment{Name: "edge"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	f.environmentID = environment.ID
	password := "scoped-password"
	scoped, err := store.CreateUser(ctx, f.admin.UserID, control.User{
		Name: "Scoped", Email: control.NewID("scoped") + "@example.test",
		Roles: []control.Role{control.RoleSecurityEngineer}, AllowedApplicationIDs: []string{f.app.ID},
	}, password)
	if err != nil {
		t.Fatalf("create scoped user: %v", err)
	}
	if f.scoped, _, err = store.Login(ctx, scoped.Email, password); err != nil {
		t.Fatalf("login scoped user: %v", err)
	}
	registered := f.serve(http.MethodPost, "/api/v1/agents/register", f.agentHeaders(f.app.Secret), `{"environment_id":"`+f.environmentID+`","hostname":"edge","version":"1.0.0"}`)
	var agent struct{ ID string }
	if err := json.Unmarshal(registered.Body.Bytes(), &agent); registered.Code != http.StatusCreated || err != nil {
		t.Fatalf("register agent: %d %s", registered.Code, registered.Body.String())
	}
	f.agentID = agent.ID
	return f
}

func (f edgeFixture) serve(method string, target string, headers map[string]string, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, request)
	return rec
}

func session(s control.Session) map[string]string {
	return map[string]string{"Authorization": "Bearer " + s.Token}
}

func (f edgeFixture) agentHeaders(secret string) map[string]string {
	return map[string]string{"X-OhMyRasp-App-ID": f.app.ID, "X-OhMyRasp-App-Secret": secret}
}

const unstorableMessage = "must be UTF-8 text without NUL characters"

// unstorableField is the error body of text no store can hold at pointer,
// in the console's envelope or the agents' frozen one.
func unstorableField(envelope string, pointer string) map[string]any {
	return map[string]any{
		"error":   envelope,
		"message": control.FieldName(pointer) + " " + unstorableMessage + ".",
		"fields":  []any{map[string]any{"path": pointer, "code": "invalid_format", "message": unstorableMessage}},
	}
}

// Text Postgres cannot hold (NUL, bytes that are not UTF-8) never reaches a
// store: in a path it names nothing, in a query or a body it is a field
// error, for the console and for agents alike. On Postgres no query a
// request sends carries it, not even a lookup answered as if it had not
// been made.
func TestTextNoStoreCanHoldNeverReachesTheStore(t *testing.T) {
	onBothStores(t, func(t *testing.T, f edgeFixture) {
		notFound := map[string]any{"error": "not_found", "message": "The requested resource does not exist."}
		attack := func(attributes string) string {
			return `{"application_id":"` + f.app.ID + `","environment_id":"` + f.environmentID + `","agent_id":"` + f.agentID + `","severity":"high","message":"m","attributes":` + attributes + `}`
		}
		for _, tc := range []struct {
			name, method, target string
			headers              map[string]string
			body                 string
			status               int
			want                 map[string]any
		}{
			{"admin: NUL in an application id", http.MethodDelete, "/api/v1/applications/app%00x", session(f.admin), "", 404, notFound},
			{"admin: invalid UTF-8 in an application id", http.MethodDelete, "/api/v1/applications/app%FF", session(f.admin), "", 404, notFound},
			{"admin: NUL behind a needless escape", http.MethodDelete, "/api/v1/applications/%61pp%00x", session(f.admin), "", 404, notFound},
			{"admin: NUL in an event id", http.MethodPost, "/api/v1/events/evt%00/export-case", session(f.admin), `{"kind":"attack"}`, 404, notFound},
			{"app-scoped: NUL in an agent id", http.MethodGet, "/api/v1/agents/%00", session(f.scoped), "", 404, notFound},
			{"app-scoped: NUL in a policy id", http.MethodGet, "/api/v1/policies/pol%00", session(f.scoped), "", 404, notFound},
			{"app-scoped: NUL in an event id", http.MethodPost, "/api/v1/events/%00/export-case", session(f.scoped), `{"kind":"attack"}`, 404, notFound},
			{"app-scoped: NUL in an environment id", http.MethodGet, "/api/v1/applications/" + f.app.ID + "/environments/env%00/settings", session(f.scoped), "", 404, notFound},
			{"app-scoped: NUL in a policy filter", http.MethodGet, "/api/v1/events?policy_id=%00", session(f.scoped), "", 400, unstorableField("invalid_request", "/policy_id")},
			{"app-scoped: NUL in an agent filter", http.MethodGet, "/api/v1/events?agent_id=agt%00", session(f.scoped), "", 400, unstorableField("invalid_request", "/agent_id")},
			{"app-scoped: invalid UTF-8 in an environment filter", http.MethodGet, "/api/v1/agents?application_id=" + f.app.ID + "&environment_id=%FF", session(f.scoped), "", 400, unstorableField("invalid_request", "/environment_id")},
			{"admin: NUL in a policy filter", http.MethodGet, "/api/v1/events?policy_id=%00", session(f.admin), "", 400, unstorableField("invalid_request", "/policy_id")},
			{"app-scoped: NUL in a body id of a write", http.MethodPost, "/api/v1/agents/batch-delete", session(f.scoped), `{"ids":["agt_ok","agt\u0000"]}`, 400, unstorableField("invalid_request", "/ids/1")},
			{"app-scoped: NUL in a body id of a read", http.MethodPost, "/api/v1/policy-assignments/preview", session(f.scoped),
				`{"action":"assign","policy_id":"pol\u0000","scope":{"kind":"application","application_id":"` + f.app.ID + `"}}`, 400, unstorableField("invalid_request", "/policy_id")},
			{"admin: NUL in a body string of a write", http.MethodPost, "/api/v1/applications", session(f.admin), `{"name":"bad\u0000name"}`, 400, unstorableField("invalid_request", "/name")},

			{"agent: NUL in the registered hostname", http.MethodPost, "/api/v1/agents/register", f.agentHeaders(f.app.Secret),
				`{"environment_id":"` + f.environmentID + `","hostname":"edge\u0000","version":"1.0.0"}`, 400, unstorableField("invalid_json", "/hostname")},
			{"agent: NUL in the registered environment id", http.MethodPost, "/api/v1/agents/register", f.agentHeaders(f.app.Secret),
				`{"environment_id":"env\u0000","hostname":"edge","version":"1.0.0"}`, 400, unstorableField("invalid_json", "/environment_id")},
			{"agent: NUL in the heartbeat status", http.MethodPost, "/api/v1/agents/" + f.agentID + "/heartbeat", f.agentHeaders(f.app.Secret),
				`{"status":"online\u0000"}`, 400, unstorableField("invalid_json", "/status")},
			{"agent: NUL in an ingested event's attributes", http.MethodPost, "/api/v1/events/attack", f.agentHeaders(f.app.Secret),
				attack(`{"request":{"uri":"/x\u0000"}}`), 400, unstorableField("invalid_json", "/attributes/request/uri")},
		} {
			rec := f.serve(tc.method, tc.target, tc.headers, tc.body)
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != tc.status || err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: expected %d %v, got %d: %s", tc.name, tc.status, tc.want, rec.Code, rec.Body.String())
			}
			if sent := f.sent.take(); len(sent) > 0 {
				t.Errorf("%s: the store sent Postgres %v", tc.name, sent)
			}
		}

		// An agent route authenticates the application before it answers
		// for an agent id no store can hold.
		for _, tc := range []struct {
			name    string
			target  string
			headers map[string]string
			status  int
			code    string
		}{
			{"NUL in the agent id", "/api/v1/agents/agt%00/policy", f.agentHeaders(f.app.Secret), 404, "agent_not_found"},
			{"NUL in the agent id, wrong secret", "/api/v1/agents/agt%00/policy", f.agentHeaders("wrong"), 401, "unauthorized"},
			{"invalid UTF-8 in the application id", "/api/v1/agents/agt_any/policy", map[string]string{"X-OhMyRasp-App-ID": "app\xff", "X-OhMyRasp-App-Secret": f.app.Secret}, 401, "unauthorized"},
		} {
			rec := f.serve(http.MethodGet, tc.target, tc.headers, "")
			var got struct{ Error string }
			_ = json.Unmarshal(rec.Body.Bytes(), &got)
			if rec.Code != tc.status || got.Error != tc.code {
				t.Errorf("agent route, %s: expected %d %s, got %d: %s", tc.name, tc.status, tc.code, rec.Code, rec.Body.String())
			}
			if sent := f.sent.take(); len(sent) > 0 {
				t.Errorf("agent route, %s: the store sent Postgres %v", tc.name, sent)
			}
		}
	})
}

// The edge refuses each request the contract refuses, at the member that
// breaks it, with the field code of the keyword it breaks. The cases named
// after a slice are the requests its handler used to accept although the
// contract refuses them. That the requests the contract allows reach their
// handlers is shown where dispatch can be observed, in httpapi
// (TestRequestsAtTheContractsEdgesReachTheirHandlers).
func TestTheEdgeRefusesWhatTheContractRefuses(t *testing.T) {
	onBothStores(t, func(t *testing.T, f edgeFixture) {
		ids := make([]string, 501)
		for i := range ids {
			ids[i] = `"agt_` + strconv.Itoa(i) + `"`
		}
		alertRule := `"name":"r","event_type":"attack","severity":"high","conditions":[],"target":"https://example.test/hook"`
		user := `"email":"edge@example.test","name":"E","password":"long-enough-password","roles":["viewer"]`
		decisionModel := `{"enabled":true,"provider":"jev","endpoint":"https://model.example.test","model":"m","block_threshold":0,"log_threshold":0,"timeout_ms":1000,"fail_mode":"open","trigger_mode":"both","require_suspicious":false,"enabled_hooks":[],"uri_allowlist":[],"uri_excludelist":[]}`
		for _, tc := range []struct {
			name, method, target, body string
			want                       [][2]string
		}{
			{"required", http.MethodPost, "/api/v1/agents/batch-delete", `{}`, [][2]string{{"/ids", "required"}}},
			{"required, every member, by pointer", http.MethodPost, "/api/v1/users", `{}`,
				[][2]string{{"/access", "required"}, {"/email", "required"}, {"/name", "required"}, {"/password", "required"}, {"/roles", "required"}}},
			{"required, in an allOf", http.MethodPost, "/api/v1/policy-assignments", `{"action":"assign","scope":{"kind":"organization"}}`, [][2]string{{"/expected_revision", "required"}}},
			{"type", http.MethodPost, "/api/v1/applications", `{"name":5}`, [][2]string{{"/name", "invalid_type"}}},
			{"type, of the whole body", http.MethodPost, "/api/v1/applications", `[1]`, [][2]string{{"", "invalid_type"}}},
			{"type, of a query parameter", http.MethodGet, "/api/v1/agents?limit=abc", "", [][2]string{{"/limit", "invalid_type"}}},
			{"type, of an empty query parameter", http.MethodGet, "/api/v1/agents?limit=", "", [][2]string{{"/limit", "invalid_type"}}},
			{"maxLength", http.MethodPost, "/api/v1/applications", `{"name":"` + strings.Repeat("a", 81) + `"}`, [][2]string{{"/name", "too_long"}}},
			{"minLength", http.MethodPost, "/api/v1/agents/batch-delete", `{"ids":[""]}`, [][2]string{{"/ids/0", "too_short"}}},
			{"maxItems", http.MethodPost, "/api/v1/agents/batch-delete", `{"ids":[` + strings.Join(ids, ",") + `]}`, [][2]string{{"/ids", "too_long"}}},
			{"minItems", http.MethodPost, "/api/v1/agents/batch-delete", `{"ids":[]}`, [][2]string{{"/ids", "too_short"}}},
			{"minProperties", http.MethodPatch, "/api/v1/agents/" + f.agentID, `{}`, [][2]string{{"", "too_short"}}},
			{"minimum, of a body member", http.MethodPost, "/api/v1/applications/" + f.app.ID + "/secret/rotate", `{"expected_secret_version":0}`, [][2]string{{"/expected_secret_version", "out_of_range"}}},
			{"minimum, of a path parameter", http.MethodGet, "/api/v1/policies/pol_edge/versions/0", "", [][2]string{{"/version", "out_of_range"}}},
			{"maximum, of a query parameter", http.MethodGet, "/api/v1/agents?limit=501", "", [][2]string{{"/limit", "out_of_range"}}},
			{"exclusiveMinimum", http.MethodPatch, "/api/v1/applications/" + f.app.ID + "/settings", `{"expected_revision":"0","decision_model":` + decisionModel + `}`,
				[][2]string{{"/decision_model/block_threshold", "out_of_range"}}},
			{"pattern", http.MethodPost, "/api/v1/applications", `{"name":" padded"}`, [][2]string{{"/name", "invalid_format"}}},
			{"format, email", http.MethodPost, "/api/v1/users", `{` + strings.Replace(user, "edge@example.test", "not-an-email", 1) + `,"access":{"mode":"all","application_ids":[]}}`, [][2]string{{"/email", "invalid_format"}}},
			{"format, date-time", http.MethodGet, "/api/v1/events?from=yesterday", "", [][2]string{{"/from", "invalid_format"}}},
			{"enum, of an item of an array parameter", http.MethodGet, "/api/v1/events?severity=urgent", "", [][2]string{{"/severity/0", "invalid"}}},
			{"enum, a value of another type is of the wrong type", http.MethodPost, "/api/v1/alert-rules", `{"enabled":true,` + strings.Replace(alertRule, `"attack"`, `5`, 1) + `}`, [][2]string{{"/event_type", "invalid_type"}}},
			{"format, a URL with a user name and password", http.MethodPost, "/api/v1/alert-rules", `{"enabled":true,` + strings.Replace(alertRule, "https://example.test/hook", "https://user:password@example.test/hook", 1) + `}`, [][2]string{{"/target", "invalid_format"}}},
			{"format, a URL without a host", http.MethodPost, "/api/v1/alert-rules", `{"enabled":true,` + strings.Replace(alertRule, "https://example.test/hook", "https:///hook", 1) + `}`, [][2]string{{"/target", "invalid_format"}}},
			{"format, a public URL with a user name", http.MethodPatch, "/api/v1/system-settings", `{"public_url":"https://operator@console.example.test"}`, [][2]string{{"/public_url", "invalid_format"}}},
			{"uniqueItems", http.MethodPost, "/api/v1/agents/batch-delete", `{"ids":["agt_a","agt_a"]}`, [][2]string{{"/ids", "invalid"}}},

			{"apps: an explicit null name is not an omitted one", http.MethodPatch, "/api/v1/applications/" + f.app.ID, `{"name":null}`, [][2]string{{"/name", "invalid_type"}}},
			{"apps: explicit null environments are not omitted ones", http.MethodPost, "/api/v1/applications", `{"name":"nulls","environments":null}`, [][2]string{{"/environments", "invalid_type"}}},
			{"alerts: enabled left out", http.MethodPost, "/api/v1/alert-rules", `{` + alertRule + `}`, [][2]string{{"/enabled", "required"}}},
			{"alerts: an event type in the wrong case", http.MethodPost, "/api/v1/alert-rules", `{"enabled":true,` + strings.Replace(alertRule, `"attack"`, `"ATTACK"`, 1) + `}`, [][2]string{{"/event_type", "invalid"}}},
			{"alerts: a delivery status the contract does not list", http.MethodGet, "/api/v1/alert-deliveries?status=cancelled", "", [][2]string{{"/status", "invalid"}}},
			{"inventory: a severity in the wrong case", http.MethodGet, "/api/v1/dependencies?min_severity=HIGH", "", [][2]string{{"/min_severity", "invalid"}}},
			{"inventory: a search over its limit before trimming", http.MethodGet, "/api/v1/dependencies?q=" + strings.Repeat("a", 200) + "%20", "", [][2]string{{"/q", "too_long"}}},
			{"users: selected access without application ids", http.MethodPost, "/api/v1/users", `{` + user + `,"access":{"mode":"selected"}}`, [][2]string{{"/access/application_ids", "required"}}},
			{"users: selected access without application ids, on update", http.MethodPatch, "/api/v1/users/" + f.admin.UserID, `{"access":{"mode":"selected"}}`, [][2]string{{"/access/application_ids", "required"}}},
		} {
			rec := f.serve(tc.method, tc.target, session(f.admin), tc.body)
			if code, fields := decodeFields(rec.Body.Bytes()); rec.Code != http.StatusBadRequest || code != "invalid_request" || !reflect.DeepEqual(fields, tc.want) {
				t.Errorf("%s: expected 400 invalid_request with %v, got %d %s with %v: %s", tc.name, tc.want, rec.Code, code, fields, rec.Body.String())
			}
		}

		refused := f.serve(http.MethodPost, "/api/v1/alert-rules", session(f.admin), `{"enabled":true,`+strings.Replace(alertRule, `"conditions":[]`, `"conditions":[{"field":"hook","operator":"contains","value":"a&&b"},{"field":"hook","operator":"contains","value":"a\n&&b"}]`, 1)+`}`)
		_, fields := decodeFields(refused.Body.Bytes())
		if want := [][2]string{{"/conditions/0/value", "invalid_format"}, {"/conditions/1/value", "invalid_format"}}; refused.Code != http.StatusBadRequest || !reflect.DeepEqual(fields, want) {
			t.Errorf("a condition value holding &&: expected 400 with %v, got %d: %s", want, refused.Code, refused.Body.String())
		}
	})
}

// decodeFields reads the code and the (pointer, field code) pairs of an
// error body.
func decodeFields(body []byte) (string, [][2]string) {
	var got struct {
		Error  string
		Fields []struct{ Path, Code string }
	}
	_ = json.Unmarshal(body, &got)
	fields := [][2]string{}
	for _, field := range got.Fields {
		fields = append(fields, [2]string{field.Path, field.Code})
	}
	return got.Error, fields
}

// A policy version an agent reports is stored as a PostgreSQL INTEGER, so
// one outside its 32 bits is refused before any store sees it, alike on
// both stores, in the agent contract's own shapes: a single report answers
// a field error, a batch rejects the item and keeps the others, and a rule
// overhead report refuses the sample. The largest INTEGER is stored.
func TestAgentPolicyVersionsFitTheirStorage(t *testing.T) {
	onBothStores(t, func(t *testing.T, f edgeFixture) {
		ids := `"application_id":"` + f.app.ID + `","environment_id":"` + f.environmentID + `","agent_id":"` + f.agentID + `"`
		event := func(version string) string {
			return `{` + ids + `,"severity":"high","message":"m","policy_version":` + version + `}`
		}
		outOfRange := map[string]any{"path": "/policy_version", "code": "out_of_range", "message": "must be between -2147483648 and 2147483647"}
		for _, tc := range []struct {
			name, target, body string
			status             int
			want               map[string]any
		}{
			{"a single report over INTEGER", "/api/v1/events/attack", event("2147483648"), 400,
				map[string]any{"error": "invalid_request", "message": "policy_version must be between -2147483648 and 2147483647.", "fields": []any{outOfRange}}},
			{"a single report under INTEGER", "/api/v1/events/error", event("-2147483649"), 400,
				map[string]any{"error": "invalid_request", "message": "policy_version must be between -2147483648 and 2147483647.", "fields": []any{outOfRange}}},
			{"a batch item over INTEGER", "/api/v1/events/batch",
				`{` + ids + `,"events":[{"client_event_id":"fits","type":"attack","severity":"high","message":"m","policy_version":2147483647},{"client_event_id":"over","type":"attack","severity":"high","message":"m","policy_version":2147483648}]}`, 202,
				map[string]any{"accepted": float64(1), "deduplicated": float64(0), "rejected": []any{map[string]any{
					"index": float64(1), "client_event_id": "over", "code": "invalid_policy_version", "message": "policy_version must be between -2147483648 and 2147483647.",
				}}}},
			{"a rule overhead sample over INTEGER", "/api/v1/telemetry/rule-overhead",
				`{` + ids + `,"samples":[{"rule_id":"r","hook":"sql","executions":1,"policy_version":4294967297}]}`, 400,
				map[string]any{"error": "invalid_request", "message": "samples.0.policy_version must be between -2147483648 and 2147483647.", "fields": []any{
					map[string]any{"path": "/samples/0/policy_version", "code": "out_of_range", "message": "must be between -2147483648 and 2147483647"},
				}}},
		} {
			rec := f.serve(http.MethodPost, tc.target, f.agentHeaders(f.app.Secret), tc.body)
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != tc.status || err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: expected %d %v, got %d: %s", tc.name, tc.status, tc.want, rec.Code, rec.Body.String())
			}
		}
		stored := f.serve(http.MethodPost, "/api/v1/events/hook", f.agentHeaders(f.app.Secret), event("2147483647"))
		var ingested struct {
			PolicyVersion int `json:"policy_version"`
		}
		if err := json.Unmarshal(stored.Body.Bytes(), &ingested); stored.Code != http.StatusAccepted || err != nil || ingested.PolicyVersion != 2147483647 {
			t.Errorf("the largest INTEGER: expected it stored, got %d: %s", stored.Code, stored.Body.String())
		}
	})
}
