package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func TestExportEventCaseSanitizesSecretsAndEnforcesRBAC(t *testing.T) {
	store := testMemoryStore(time.Now)
	handler := NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))).Routes()

	// Seed a security event containing secrets that must be redacted on export.
	seeded, err := store.IngestEvent(t.Context(), control.SecurityEvent{
		Type:          "attack",
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		AgentID:       "agt_test_1",
		Hook:          "sql",
		Algorithm:     "java8_sql_statement_injection",
		Severity:      "high",
		Message:       "Matched query with Bearer supersecret12345 and user@corp.example.com",
		OccurredAt:    time.Now().UTC(),
		Attributes: map[string]any{
			"uri":           "/api/orders",
			"query":         "id=10",
			"authorization": "Bearer topsecret9999",
			"cookie":        "JSESSIONID=secret-cookie-value",
			"payload":       "https://admin:hunter2@db.internal/app",
			"jwt_note":      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature12345",
		},
	})
	if err != nil {
		t.Fatalf("seed event: %v", err)
	}

	for range 1001 {
		if _, err := store.IngestEvent(t.Context(), control.SecurityEvent{Type: "attack", OccurredAt: seeded.OccurredAt.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Unauthenticated caller must get 401.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/events/"+seeded.ID+"/export-case", strings.NewReader(`{"kind":"benign"}`))
	reqUnauth.Header.Set("Content-Type", "application/json")
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", recUnauth.Code)
	}

	// Login as admin (all human roles hold events:read).
	loginBody := bytes.NewBufferString(`{"email":"admin@ohmyrasp.local","password":"change-me"}`)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", loginBody)
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Session struct {
			Token string `json:"token"`
		} `json:"session"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	if loginResp.Session.Token == "" {
		t.Fatalf("empty session token from login: %s", loginRec.Body.String())
	}

	// 2. Export as benign FP feedback case -> 200 with strict redaction and TOML preview.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/events/"+seeded.ID+"/export-case", strings.NewReader(`{"kind":"benign","case_name":"fp-order-query","include_toml":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+loginResp.Session.Token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 export-case, got %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, secret := range []string{"supersecret12345", "topsecret9999", "secret-cookie-value", "hunter2", "signature12345", "user@corp.example.com"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("exported case leaked secret %q in response: %s", secret, raw)
		}
	}
	var out struct {
		EventID        string         `json:"event_id"`
		Kind           string         `json:"kind"`
		RuleFamily     string         `json:"rule_family"`
		CaseName       string         `json:"case_name"`
		TomlPreview    string         `json:"toml_preview"`
		RedactedFields []string       `json:"redacted_fields"`
		SanitizedCase  map[string]any `json:"sanitized_case"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if out.EventID != seeded.ID || out.Kind != "benign" || out.CaseName != "fp-order-query" {
		t.Fatalf("unexpected export header: %+v", out)
	}
	if !strings.Contains(out.TomlPreview, `expect = "allow"`) {
		t.Fatalf("expected benign TOML preview with expect=allow, got:\n%s", out.TomlPreview)
	}
	if len(out.RedactedFields) < 4 {
		t.Fatalf("expected >=4 redacted fields, got %v", out.RedactedFields)
	}

	// 3. Unknown event ID -> 404.
	req404 := httptest.NewRequest(http.MethodPost, "/api/v1/events/evt_missing/export-case", strings.NewReader(`{"kind":"attack"}`))
	req404.Header.Set("Content-Type", "application/json")
	req404.Header.Set("Authorization", "Bearer "+loginResp.Session.Token)
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown event, got %d", rec404.Code)
	}
}

func TestExportRedactionCorpus(t *testing.T) {
	data, err := os.ReadFile("testdata/case_export_redaction.json")
	if err != nil {
		t.Fatal(err)
	}
	var samples [][2]string
	if err := json.Unmarshal(data, &samples); err != nil {
		t.Fatal(err)
	}
	for _, pair := range samples {
		event := control.SecurityEvent{ID: "evt_sample", Hook: "request", Algorithm: "request_scanner", Message: pair[0],
			Attributes: map[string]any{"query": pair[0]}}
		exported, err := buildEventCaseExport(event, generated.EventCaseExportRequest{Kind: "benign"})
		if err != nil {
			t.Fatal(err)
		}
		if got := exported.SanitizedCase["message"]; got != pair[1] {
			t.Fatalf("redacted %q, want %q", got, pair[1])
		}
		if !slices.Contains(exported.RedactedFields, "message") {
			t.Fatal("missing field receipt")
		}
		data, err := json.Marshal(exported)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("EXPORT_SAMPLE %s", data)
	}
}

// exportJSON is everything an export hands the caller, as one string to
// search: the sanitized case and the TOML built from it.
func exportJSON(t *testing.T, attributes map[string]any) (generated.EventCaseExportResponse, string) {
	t.Helper()
	exported, err := buildEventCaseExport(control.SecurityEvent{ID: "evt_h4", Hook: "request", Algorithm: "request_scanner", Message: "m", Attributes: attributes},
		generated.EventCaseExportRequest{Kind: "attack"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(exported)
	if err != nil {
		t.Fatal(err)
	}
	return exported, string(encoded)
}

// Every string representation of request data that carries a credential is
// redacted, in the JSON and in the TOML, and the export says where.
func TestExportRedactsCredentialsInEveryRepresentation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		attributes map[string]any
		secret     string
		receipt    string
	}{
		{"raw header block", map[string]any{"request.headers": "Cookie: sid=private-session"}, "private-session", "attributes.request.headers"},
		{"raw header lines", map[string]any{"request.headers": []any{"Cookie: sid=private-session"}}, "private-session", "attributes.request.headers"},
		{"raw body", map[string]any{"request.body": `{"token":"private-token"}`}, "private-token", "attributes.request.body"},
		{"structured body", map[string]any{"request": map[string]any{"body": map[string]any{"otp": "private-token"}}}, "private-token", "attributes.request.body"},
		{"referer in a dotted key", map[string]any{"request.headers.Referer": "https://example.test/?access_token=private-token"}, "private-token", "attributes.request.headers.Referer"},
		{"referer in a headers object", map[string]any{"request.headers": map[string]any{"Referer": "https://example.test/?access_token=private-token"}}, "private-token", "attributes.request.headers.Referer"},
		{"header that is not on the allowlist", map[string]any{"request.headers": map[string]any{"X-Internal-Trace": "private-trace"}}, "private-trace", "attributes.request.headers.X-Internal-Trace"},
		{"request line in the payload", map[string]any{"detail.payload": "GET /download?token=private-token"}, "private-token", "attributes.detail.payload"},
		{"payload in a nested detail", map[string]any{"detail": map[string]any{"payload": "GET /download?token=private-token"}}, "private-token", "attributes.detail.payload"},
		{"hyphenated parameter name", map[string]any{"request.query": "api-key=private-key"}, "private-key", "attributes.request.query"},
		{"upper case parameter name", map[string]any{"request.query": "API_KEY=private-key&x=1"}, "private-key", "attributes.request.query"},
		{"camel case parameter name", map[string]any{"request.query": "apiKey=private-key"}, "private-key", "attributes.request.query"},
		{"oauth code in the uri", map[string]any{"request.uri": "/callback?code=private-code"}, "private-code", "attributes.request.uri"},
		{"signature in the uri", map[string]any{"request.uri": "/file?sig=private-sig&x=1"}, "private-sig", "attributes.request.uri"},
		{"token in a json payload", map[string]any{"detail.payload": `{"access-token": "private-token"}`}, "private-token", "attributes.detail.payload"},
		{"cookie header in the payload", map[string]any{"detail.payload": "Cookie: sid=private-session; theme=dark"}, "private-session", "attributes.detail.payload"},
		{"cookie header in a raw request", map[string]any{"detail.payload": "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: sid=private-session"}, "private-session", "attributes.detail.payload"},
		{"escaped raw request", map[string]any{"detail.payload": `GET / HTTP/1.1\r\nX-Trace: private-trace`}, "private-trace", "attributes.detail.payload"},
		{"raw response", map[string]any{"detail.output": "HTTP/1.1 302 Found\nLocation: /home\nX-Session: private-session"}, "private-session", "attributes.detail.output"},
		{"set-cookie header in text", map[string]any{"detail.output": "Set-Cookie: sid=private-session; Path=/"}, "private-session", "attributes.detail.output"},
		{"digest authorization in a command", map[string]any{"detail.command": "Authorization: Digest username=alice, response=private-response"}, "private-response", "attributes.detail.command"},
		{"digest credentials without a header name", map[string]any{"detail.command": "curl --header Digest username=alice, response=private-response"}, "private-response", "attributes.detail.command"},
		{"proxy authorization in text", map[string]any{"message.text": "Proxy-Authorization: Negotiate private-negotiate"}, "private-negotiate", "attributes.message.text"},
		{"api key header in text", map[string]any{"detail.payload": "X-Api-Key: private-key"}, "private-key", "attributes.detail.payload"},
		{"api key header spelled another way", map[string]any{"detail.payload": "x_api_key : private-key"}, "private-key", "attributes.detail.payload"},
		{"authorization member of serialized json", map[string]any{"detail.payload": `{"Authorization": "Negotiate private-negotiate", "Accept": "*/*"}`}, "private-negotiate", "attributes.detail.payload"},
		{"cookie after another header on one line", map[string]any{"detail.payload": "Accept: */* Cookie: sid=private-session"}, "private-session", "attributes.detail.payload"},
		{"oauth code in the uri fragment", map[string]any{"request.uri": "/callback#code=private-code"}, "private-code", "attributes.request.uri"},
		{"implicit grant token in the fragment", map[string]any{"detail.url": "https://app.test/cb#state=1&access_token=private-token"}, "private-token", "attributes.detail.url"},
		{"secret behind percent-encoding", map[string]any{"request.uri": "/go?next=%2Flogin%3Ftoken%3Dprivate-token"}, "private-token", "attributes.request.uri"},
		{"raw request attribute", map[string]any{"request.raw": "POST /x private-raw"}, "private-raw", "attributes.request.raw"},
		{"object under an allowed header", map[string]any{"request.headers": map[string]any{"User-Agent": map[string]any{"sid": "private-session"}}}, "private-session", "attributes.request.headers.User-Agent"},
		{"object inside an allowed header list", map[string]any{"request.headers": map[string]any{"Accept": []any{"text/html", map[string]any{"sid": "private-session"}}}}, "private-session", "attributes.request.headers.Accept"},
		{"header whose name contains an allowed one", map[string]any{"request.headers": map[string]any{"X-Header-Host": "private-internal-value"}}, "private-internal-value", "attributes.request.headers.X-Header-Host"},
		{"dotted header whose name contains an allowed one", map[string]any{"request.headers.X-Header-Host": "private-internal-value"}, "private-internal-value", "attributes.request.headers.X-Header-Host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exported, encoded := exportJSON(t, tc.attributes)
			if strings.Contains(encoded, tc.secret) {
				t.Fatalf("export leaked %q: %s", tc.secret, encoded)
			}
			if !slices.Contains(exported.RedactedFields, tc.receipt) {
				t.Fatalf("expected the receipt %q, got %v", tc.receipt, exported.RedactedFields)
			}
			if exported.TomlPreview == nil || strings.Contains(*exported.TomlPreview, "verified secret-free") {
				t.Fatalf("expected a TOML preview that makes no claim to be verified, got %v", exported.TomlPreview)
			}
			if strings.Contains(*exported.TomlPreview, tc.secret) {
				t.Fatalf("TOML leaked %q:\n%s", tc.secret, *exported.TomlPreview)
			}
		})
	}

	exported, _ := exportJSON(t, map[string]any{
		"request.uri":     "/callback?code=private-code&state=x",
		"request.query":   "api-key=private-key&page=2",
		"detail.payload":  "GET /download?token=private-token&file=a.txt",
		"request.headers": map[string]any{"Referer": "https://example.test/?access_token=private-token&p=1", "Accept": "text/html", "Cookie": "sid=private-session"},
	})
	attributes := exported.SanitizedCase["attributes"].(map[string]any)
	want := map[string]any{
		"request.uri":     "/callback?code=<REDACTED>&state=x",
		"request.query":   "api-key=<REDACTED>&page=2",
		"detail.payload":  "GET /download?token=<REDACTED>&file=a.txt",
		"request.headers": map[string]any{"Referer": "https://example.test/?access_token=<REDACTED>&p=1", "Accept": "text/html", "Cookie": "<REDACTED>"},
	}
	if got, expected := mustJSON(t, attributes), mustJSON(t, want); got != expected {
		t.Fatalf("sanitized attributes\n got: %s\nwant: %s", got, expected)
	}
	for _, line := range []string{`uri = "/callback?code=<REDACTED>&state=x"`, `query = "api-key=<REDACTED>&page=2"`, `payload = "GET /download?token=<REDACTED>&file=a.txt"`} {
		if !slices.Contains(strings.Split(*exported.TomlPreview, "\n"), line) {
			t.Fatalf("expected TOML line %s in:\n%s", line, *exported.TomlPreview)
		}
	}
	if !strings.HasPrefix(*exported.TomlPreview, "# Exported sanitized feedback regression case; review before sharing\n") {
		t.Fatalf("unexpected TOML header:\n%s", *exported.TomlPreview)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// Every IP address becomes a placeholder for its category, wherever it is
// written; one address is one placeholder, and public addresses are numbered
// in the order they are met.
func TestExportReplacesEveryAddressWithAPlaceholder(t *testing.T) {
	attributes := map[string]any{
		"client_ip":       "203.0.113.7",
		"request.uri":     "http://198.51.100.9:8080/a?next=http://[2001:db8::5]:443/x",
		"request.headers": map[string]any{"X-Forwarded-For": "203.0.113.7, 10.1.2.3, 198.51.100.9", "Forwarded": `for=192.0.2.60;proto=http;by=203.0.113.43, for="[2001:db8:cafe::17]:4711", for=_hidden`, "Host": "[::1]:8080"},
		"detail.target":   "169.254.169.254",
		"detail.payload":  "fetch http://127.0.0.1:6379/ and http://[fd00::1]/ then 010.000.000.001 and ::ffff:10.0.0.9.",
		"nested":          map[string]any{"deep": []any{map[string]any{"addr": "peer 172.16.0.4:99 via fe80::1%eth0"}}},
		"request.query":   "from=198.51.100.9&client_ip=203.0.113.7&to=2001:db8::5",
		"note":            "no address here: 10:30:45 version 1.2.3",
	}
	exported, encoded := exportJSON(t, attributes)
	for _, literal := range []string{
		"203.0.113.7", "10.1.2.3", "198.51.100.9", "192.0.2.60", "203.0.113.43", "2001:db8::5", "2001:db8:cafe::17",
		"_hidden", "169.254.169.254", "127.0.0.1", "fd00::1", "010.000.000.001", "10.0.0.9", "172.16.0.4", "fe80::1",
	} {
		if strings.Contains(encoded, literal) {
			t.Fatalf("export kept %q: %s", literal, encoded)
		}
	}
	got := exported.SanitizedCase["attributes"].(map[string]any)
	want := map[string]any{
		"client_ip":       "<public-1>",
		"request.uri":     "http://<public-5>:8080/a?next=http://[<public-6>]:443/x",
		"request.headers": map[string]any{"X-Forwarded-For": "<public-1>, <private>, <public-5>", "Forwarded": `for=<public-2>;proto=http;by=<public-3>, for="[<public-4>]:4711", for=<REDACTED>`, "Host": "[<loopback>]:8080"},
		"detail.target":   "<link-local>",
		"detail.payload":  "fetch http://<loopback>:6379/ and http://[<unique-local>]/ then <private> and <private>.",
		"nested":          map[string]any{"deep": []any{map[string]any{"addr": "peer <private>:99 via <link-local>%eth0"}}},
		"request.query":   "from=<public-5>&client_ip=<public-1>&to=<public-6>",
		"note":            "no address here: 10:30:45 version 1.2.3",
	}
	if g, w := mustJSON(t, got), mustJSON(t, want); g != w {
		t.Fatalf("sanitized attributes\n got: %s\nwant: %s", g, w)
	}
	for _, path := range []string{"attributes.client_ip", "attributes.detail.target", "attributes.detail.payload", "attributes.request.uri", "attributes.request.query", "attributes.request.headers.Forwarded"} {
		if !slices.Contains(exported.RedactedFields, path) {
			t.Fatalf("expected the receipt %q, got %v", path, exported.RedactedFields)
		}
	}
	if strings.Contains(*exported.TomlPreview, "169.254") || !strings.Contains(*exported.TomlPreview, `target = "<link-local>"`) {
		t.Fatalf("expected the placeholder in the TOML:\n%s", *exported.TomlPreview)
	}
	again, _ := exportJSON(t, attributes)
	if mustJSON(t, again.SanitizedCase["attributes"]) != mustJSON(t, got) {
		t.Fatal("expected the same export every time")
	}
}

// What carries no credential is kept as it was: allowed headers as a scalar
// or a list of strings, header-like text whose name holds no secret, the
// start line of a raw request, a fragment that is not parameters, and a
// percent-encoded value that needs no change.
func TestExportKeepsWhatCarriesNoCredential(t *testing.T) {
	attributes := map[string]any{
		"request.headers": map[string]any{"Accept": []any{"text/html", "application/json"}, "Content-Length": float64(12), "Host": "example.test"},
		"detail.payload":  "GET /a HTTP/1.1\r\nCookie: sid=private-session",
		"detail.note":     "Host: example.test; see /docs#section-2 and /go?next=%2Fhome",
	}
	exported, _ := exportJSON(t, attributes)
	got := exported.SanitizedCase["attributes"].(map[string]any)
	want := map[string]any{
		"request.headers": map[string]any{"Accept": []any{"text/html", "application/json"}, "Content-Length": float64(12), "Host": "example.test"},
		"detail.payload":  "GET /a HTTP/1.1\r\n<REDACTED>",
		"detail.note":     "Host: example.test; see /docs#section-2 and /go?next=%2Fhome",
	}
	if g, w := mustJSON(t, got), mustJSON(t, want); g != w {
		t.Fatalf("sanitized attributes\n got: %s\nwant: %s", g, w)
	}
	for _, path := range []string{"attributes.request.headers.Accept", "attributes.detail.note"} {
		if slices.Contains(exported.RedactedFields, path) {
			t.Fatalf("expected no receipt for the unchanged %s, got %v", path, exported.RedactedFields)
		}
	}
}

// Addresses are found inside longer runs of address characters and behind
// percent-encoding, in values and in keys; receipts name sanitized keys only.
// Public addresses are numbered in the order the case reads; text the input
// writes in the placeholder namespace is shown as ‹name›; keys that sanitize
// alike are kept apart.
func TestExportFindsEveryAddressAndKeepsPlaceholdersUnambiguous(t *testing.T) {
	attributes := map[string]any{
		"detail.payload":     "peer:203.0.113.7:443 and addr:2001:db8::42, java 1.8.0.292 at 12:30:45",
		"detail.203.0.113.9": "keyed by an address",
		"request.uri":        "http://203.0.113.1/?client_ip=198.51.100.2&next=2001%3Adb8%3A%3A42",
		"detail.literal":     "<public-1> and <REDACTED> and <public-#7> were in the input",
		"peers":              map[string]any{"10.0.0.1": "a", "10.0.0.2": "b", "10.0.0.3~2": "c", "<private>": "d"},
	}
	exported, encoded := exportJSON(t, attributes)
	for _, literal := range []string{"203.0.113.7", "2001:db8::42", "203.0.113.9", "203.0.113.1", "198.51.100.2", "2001%3Adb8%3A%3A42", "10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		if strings.Contains(encoded, literal) {
			t.Fatalf("export kept %q: %s", literal, encoded)
		}
	}
	got := exported.SanitizedCase["attributes"].(map[string]any)
	want := map[string]any{
		"detail.<public-1>": "keyed by an address",
		"detail.literal":    "‹public-1› and ‹REDACTED› and ‹public-#7› were in the input",
		"detail.payload":    "peer:<public-2>:443 and addr:<public-3>, java 1.8.0.292 at 12:30:45",
		"peers":             map[string]any{"<private>": "a", "<private>~3": "b", "<private>~2": "c", "‹private›": "d"},
		"request.uri":       "http://<public-4>/?client_ip=<public-5>&next=<public-3>",
	}
	if g, w := mustJSON(t, got), mustJSON(t, want); g != w {
		t.Fatalf("sanitized attributes\n got: %s\nwant: %s", g, w)
	}
	for _, path := range []string{"attributes.detail.<public-1>", "attributes.detail.literal", "attributes.detail.payload", "attributes.request.uri", "attributes.peers.<private>", "attributes.peers.<private>~2", "attributes.peers.<private>~3", "attributes.peers.‹private›"} {
		if !slices.Contains(exported.RedactedFields, path) {
			t.Fatalf("expected the receipt %q, got %v", path, exported.RedactedFields)
		}
	}
	for _, path := range exported.RedactedFields {
		if strings.Contains(path, "#") {
			t.Fatalf("expected receipts to carry numbered placeholders only, got %q", path)
		}
	}
	if !strings.Contains(*exported.TomlPreview, `payload = "peer:<public-2>:443 and addr:<public-3>, java 1.8.0.292 at 12:30:45"`) {
		t.Fatalf("expected the numbered placeholders in the TOML:\n%s", *exported.TomlPreview)
	}
}
