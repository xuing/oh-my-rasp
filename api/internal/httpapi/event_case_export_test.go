package httpapi

import (
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// exportCasesOut, when set, is a directory each exported case is written to,
// so scripts/import_feedback.py can be run on what the export produces.
var exportCasesOut = flag.String("export-cases-out", "", "directory to write every case the export tests produce")

// exportCase exports event id through the API and returns the response.
func exportCase(t *testing.T, client *testClient, token string, id string, body map[string]any) map[string]any {
	t.Helper()
	response := client.request(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", token, body)
	if *exportCasesOut != "" {
		encoded, _ := json.MarshalIndent(response, "", "  ")
		name := strings.NewReplacer("/", "_", " ", "_").Replace(t.Name()) + "-" + id + ".json"
		if err := os.WriteFile(filepath.Join(*exportCasesOut, name), encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return response
}

// responseStrings is every string of a decoded response with its JSON Pointer.
func responseStrings(value any, pointer string, visit func(pointer string, text string)) {
	switch typed := value.(type) {
	case string:
		visit(pointer, typed)
	case map[string]any:
		for key, item := range typed {
			responseStrings(item, pointer+"/"+strings.NewReplacer("~", "~0", "/", "~1").Replace(key), visit)
		}
	case []any:
		for i, item := range typed {
			responseStrings(item, pointer+"/"+strconv.Itoa(i), visit)
		}
	}
}

func stringList(t *testing.T, response map[string]any, member string) []string {
	t.Helper()
	items, ok := response[member].([]any)
	if !ok {
		t.Fatalf("expected %s to be a list, got %#v", member, response[member])
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.(string)
	}
	return out
}

type caseFinding struct{ Path, Pattern string }

func findingsOf(t *testing.T, response map[string]any) []caseFinding {
	t.Helper()
	items, ok := response["verbatim_findings"].([]any)
	if !ok {
		t.Fatalf("expected verbatim_findings to be a list, got %#v", response["verbatim_findings"])
	}
	out := make([]caseFinding, len(items))
	for i, item := range items {
		finding := item.(map[string]any)
		out[i] = caseFinding{Path: finding["path"].(string), Pattern: finding["pattern"].(string)}
	}
	return out
}

// The case keeps the event's detector inputs and nothing else of its text:
// credentials in other attributes and in the message are not in it, and an
// input with a credential is named for review and reported as the importer
// would refuse it.
func TestExportEventCaseKeepsOnlyDetectorInputsAndChecksAccess(t *testing.T) {
	client := newTestClient(t)
	id := client.seedEvent(t, control.SecurityEvent{
		Hook: "sql", Algorithm: "java8_sql_statement_injection", Severity: "high",
		Message: "Matched query with Bearer supersecret12345 and user@corp.example.com",
		Attributes: map[string]any{
			"uri":           "/api/orders",
			"query":         "id=10",
			"authorization": "Bearer topsecret9999",
			"cookie":        "JSESSIONID=secret-cookie-value",
			"payload":       "https://admin:hunter2@db.internal/app",
			"jwt_note":      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature12345",
		},
	})
	if rec := client.raw(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", "", nil, map[string]any{"kind": "benign"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without a session, got %d", rec.Code)
	}
	token := client.login(t)
	if rec := client.raw(t, http.MethodPost, "/api/v1/events/evt_missing/export-case", token, nil, map[string]any{"kind": "attack"}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for an unknown event, got %d", rec.Code)
	}

	out := exportCase(t, client, token, id, map[string]any{"kind": "benign", "case_name": "fp-order-query", "include_toml": true})
	encoded, _ := json.Marshal(out)
	for _, secret := range []string{"supersecret12345", "topsecret9999", "secret-cookie-value", "signature12345", "user@corp.example.com"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("export leaked %q: %s", secret, encoded)
		}
	}
	sanitized := objectValue(t, out, "sanitized_case")
	wantAttributes := map[string]any{"uri": "/api/orders", "query": "id=10", "payload": "https://admin:hunter2@db.internal/app"}
	if got := objectValue(t, sanitized, "attributes"); !reflect.DeepEqual(got, wantAttributes) {
		t.Fatalf("expected the detector inputs as observed, got %v", got)
	}
	if got, want := stringList(t, out, "verbatim_fields"), []string{"/attributes/payload", "/attributes/query", "/attributes/uri"}; !slices.Equal(got, want) {
		t.Fatalf("expected verbatim fields %v, got %v", want, got)
	}
	if got, want := stringList(t, out, "redacted_fields"), []string{"/attributes"}; !slices.Equal(got, want) {
		t.Fatalf("expected redacted fields %v, got %v", want, got)
	}
	wantFindings := []caseFinding{{"/sanitized_case/attributes/payload", "url_userinfo"}, {"/toml_preview", "url_userinfo"}}
	if got := findingsOf(t, out); !slices.Equal(got, wantFindings) {
		t.Fatalf("expected findings %v, got %v", wantFindings, got)
	}
	if out["event_id"] != id || out["kind"] != "benign" || out["case_name"] != "fp-order-query" || sanitized["case_name"] != "fp-order-query" {
		t.Fatalf("unexpected export header: %v", out)
	}
	if sanitized["message"] != "benign case for rule sql_statement_injection on hook sql" || out["rule_family"] != "sql_statement_injection" {
		t.Fatalf("expected a message written from the kind, hook and rule family, got %v", sanitized)
	}
	if preview := stringValue(t, out, "toml_preview"); !slices.Contains(strings.Split(preview, "\n"), `expect = "allow"`) {
		t.Fatalf("expected a benign TOML preview, got:\n%s", preview)
	}
}

// Every input the third review found leaking comes out without the leaked
// text, because its member is left out or because it is a detector input the
// response names for review. A leaked text may appear only in that verbatim
// member and in the TOML preview of it.
func TestExportLeavesOutWhatTheReviewFoundLeaking(t *testing.T) {
	cases := []struct {
		name       string
		attributes map[string]any
		message    string
		leaked     string
		verbatim   string // the member's pointer when it is a detector input
	}{
		{name: "H3 dotted api key header", attributes: map[string]any{"detail.payload": "X.Api.Key: private-value"}, leaked: "private-value", verbatim: "/attributes/detail.payload"},
		{name: "H3 serialized cookie", attributes: map[string]any{"detail.payload": `{\"Cookie\":\"sid=private-session\"}`}, leaked: "private-session", verbatim: "/attributes/detail.payload"},
		{name: "H3 raw message", attributes: map[string]any{"detail.payload": "POST  /submit HTTP/1.1\r\nX-Trace: private-trace\r\n\r\nprivate-body"}, leaked: "private-trace", verbatim: "/attributes/detail.payload"},
		{name: "H3 userinfo", attributes: map[string]any{"detail.command": "https://private-token@localhost/file"}, leaked: "private-token", verbatim: "/attributes/detail.command"},
		{name: "H3 quoted code", attributes: map[string]any{"request.uri": "/callback?code='private-value'"}, leaked: "private-value", verbatim: "/attributes/request.uri"},
		{name: "H3 double-encoded name", attributes: map[string]any{"request.uri": "/go?%2574oken=private-value"}, leaked: "private-value", verbatim: "/attributes/request.uri"},
		{name: "H3 encoded fragment", attributes: map[string]any{"request.uri": "/cb#%63ode%3Dprivate-value"}, leaked: "private-value", verbatim: "/attributes/request.uri"},
		{name: "H3 the same outside the inputs", attributes: map[string]any{"trace": "X.Api.Key: private-value", "headers": `{"Cookie":"sid=private-session"}`}, leaked: "private-"},
		{name: "H4 double-encoded IPv6 query", attributes: map[string]any{"request.uri": "/lookup?next=2001%253Adb8%253A%253A42"}, leaked: "2001%253Adb8", verbatim: "/attributes/request.uri"},
		{name: "H4 double-encoded IPv4 query", attributes: map[string]any{"request.uri": "/lookup?next=203%252E0%252E113%252E7"}, leaked: "203%252E0%252E113%252E7", verbatim: "/attributes/request.uri"},
		{name: "H4 encoded path", attributes: map[string]any{"request.uri": "/proxy/203%2E0%2E113%2E7"}, leaked: "203%2E0%2E113%2E7", verbatim: "/attributes/request.uri"},
		{name: "H4 encoded bracketed IPv6", attributes: map[string]any{"detail.payload": "http://[2001%3Adb8%3A%3A42]/resource"}, leaked: "2001%3Adb8", verbatim: "/attributes/detail.payload"},
		{name: "H4 zoned address", attributes: map[string]any{"peer": "fe80::1%eth0"}, leaked: "eth0"},
		{name: "H4 encoded address in a value outside the inputs", attributes: map[string]any{"forwarded": map[string]any{"for": "203%2E0%2E113%2E7"}}, leaked: "203%2E0%2E113%2E7"},
		{name: "M6 address in the message", attributes: map[string]any{}, message: "seen from 198.51.100.2 as <public-1> and ‹public-1›", leaked: "198.51.100.2"},
		{name: "M6 dotted and nested keys", attributes: map[string]any{"a.b": "10.0.0.1", "a": map[string]any{"b": "10.0.0.2"}}, leaked: "10.0.0."},
		{name: "M7 question marks outside the inputs", attributes: map[string]any{"note": strings.Repeat("?", 1<<20) + "private-tail"}, leaked: "private-tail"},
		{name: "M7 question marks in an input", attributes: map[string]any{"detail.payload": strings.Repeat("?", 1<<20) + "private-tail"}, leaked: "private-tail", verbatim: "/attributes/detail.payload"},
	}
	client := newTestClient(t)
	token := client.login(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			message := tc.message
			if message == "" {
				message = "detected"
			}
			id := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Algorithm: "sql_userinput", Severity: "high", Message: message, Attributes: tc.attributes})
			out := exportCase(t, client, token, id, map[string]any{"kind": "attack", "include_toml": true})
			verbatim := stringList(t, out, "verbatim_fields")
			if tc.verbatim != "" && !slices.Contains(verbatim, tc.verbatim) {
				t.Fatalf("expected %s named verbatim, got %v", tc.verbatim, verbatim)
			}
			responseStrings(out, "", func(pointer string, text string) {
				if !strings.Contains(text, tc.leaked) {
					return
				}
				switch {
				case tc.verbatim != "" && (pointer == "/sanitized_case"+tc.verbatim || pointer == "/toml_preview"):
				default:
					t.Fatalf("%q leaked at %s", tc.leaked, pointer)
				}
			})
			for _, pointer := range stringList(t, out, "redacted_fields") {
				if pointer != "/attributes" {
					t.Fatalf("expected only attributes left out, got %s", pointer)
				}
			}
		})
	}
}

// Receipts name the case's members: the inputs kept, by pointer, and that
// attributes were left out, without the event's keys.
func TestExportNamesMembersByJSONPointer(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "ssrf", Severity: "high", Message: "m", Attributes: map[string]any{
		"a.b":     "10.0.0.1",
		"a":       map[string]any{"b": "10.0.0.2"},
		"x/y~z":   "1",
		"request": map[string]any{"uri": "/nested", "headers": map[string]any{"Cookie": "sid=1"}},
	}})
	out := exportCase(t, client, token, id, map[string]any{"kind": "attack"})
	if got, want := stringList(t, out, "redacted_fields"), []string{"/attributes"}; !slices.Equal(got, want) {
		t.Fatalf("expected redacted fields %v, got %v", want, got)
	}
	if got, want := stringList(t, out, "verbatim_fields"), []string{"/attributes/request/uri"}; !slices.Equal(got, want) {
		t.Fatalf("expected verbatim fields %v, got %v", want, got)
	}
	wantAttributes := map[string]any{"request": map[string]any{"uri": "/nested"}}
	if got := objectValue(t, objectValue(t, out, "sanitized_case"), "attributes"); !reflect.DeepEqual(got, wantAttributes) {
		t.Fatalf("expected the nested input kept in its shape, got %v", got)
	}
}

// A detector input is copied as observed, whatever it holds, in the JSON case
// and in the TOML preview.
func TestExportKeepsDetectorInputsByteForByte(t *testing.T) {
	text := " ' OR 1=1 --\t\n\r<script>&amp;\u2028\u00a0\\x27 \"quoted\" \x7f\u0001 ünïcødé 203.0.113.7 %2E "
	attributes := map[string]any{
		"detail.payload":     text,
		"detail.args":        map[string]any{"argv": []any{"sh", "-c", text}, "count": float64(3)},
		"detail.flag":        true,
		"request.uri":        "/a/../b?c=%2e%2e&d=" + text,
		"request.method":     "PoSt",
		"request.query":      text,
		"request.correlated": "true",
		"stack":              []any{"com.acme.A.b(A.java:1)"},
	}
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "command", Algorithm: "command_userinput", Severity: "critical", Message: "m", Attributes: attributes})
	out := exportCase(t, client, token, id, map[string]any{"kind": "attack", "include_toml": true})
	if got := objectValue(t, objectValue(t, out, "sanitized_case"), "attributes"); !reflect.DeepEqual(got, attributes) {
		t.Fatalf("expected every input as observed\n got: %#v\nwant: %#v", got, attributes)
	}
	if got := stringList(t, out, "redacted_fields"); len(got) != 0 {
		t.Fatalf("expected nothing left out, got %v", got)
	}
	// A TOML basic string's escapes are JSON's, so the preview's value decodes
	// back to the input.
	preview := stringValue(t, out, "toml_preview")
	values := map[string]string{}
	for _, line := range strings.Split(preview, "\n") {
		if key, value, ok := strings.Cut(line, " = "); ok {
			values[key] = value
		}
	}
	for key, want := range map[string]string{"payload": text, "query": text, "method": "PoSt"} {
		var got string
		if err := json.Unmarshal([]byte(values[key]), &got); err != nil || got != want {
			t.Fatalf("expected TOML %s to read back as the input, got %s (%v)", key, values[key], err)
		}
	}
}

// The export cannot carry a key the catalog does not list: whatever keys an
// event reports, at the top, nested, as a detail or inside the detail object,
// and whatever it calls its hook and algorithm, none of that text reaches any
// member of the response.
func TestExportCannotCarryAnUnlistedKey(t *testing.T) {
	const marker = "unlisted"
	attributes := map[string]any{
		"unlisted key":                   "value-1",
		"Bearer unlisted":                "value-2",
		"detail.unlisted key":            "value-3",
		"detail./unlisted":               "value-4",
		"request":                        map[string]any{"uri": "/kept", "unlisted": "value-5", "headers": map[string]any{"unlisted": "value-6"}},
		"detail":                         map[string]any{"payload": "kept", "unlisted~key": "value-7"},
		"request.header.unlisted-header": "value-8",
		"query":                          "kept",
	}
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "sql unlisted", Algorithm: "unlisted/algorithm", Severity: "unlisted", Message: "unlisted message", Attributes: attributes})
	out := exportCase(t, client, token, id, map[string]any{"kind": "attack", "include_toml": true})
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), marker) || strings.Contains(string(encoded), "value-") {
		t.Fatalf("expected no unlisted key or its value in the export: %s", encoded)
	}
	if got, want := stringList(t, out, "verbatim_fields"), []string{"/attributes/detail/payload", "/attributes/query", "/attributes/request/uri"}; !slices.Equal(got, want) {
		t.Fatalf("expected verbatim fields %v, got %v", want, got)
	}
	if got, want := stringList(t, out, "redacted_fields"), []string{"/algorithm", "/attributes", "/hook"}; !slices.Equal(got, want) {
		t.Fatalf("expected redacted fields %v, got %v", want, got)
	}
}

// The response reports each string the importer would refuse, at its pointer,
// including what only the TOML preview spells out; a credential the importer
// accepts is not reported.
func TestExportReportsWhatTheImporterRefuses(t *testing.T) {
	cases := []struct {
		name       string
		attributes map[string]any
		want       []caseFinding
	}{
		{"bearer", map[string]any{"detail.payload": "Authorization: Bearer abcdefgh123"}, []caseFinding{{"/sanitized_case/attributes/detail.payload", "bearer_or_basic_credential"}, {"/toml_preview", "bearer_or_basic_credential"}}},
		{"no-break space is Python whitespace", map[string]any{"detail.payload": "Bearer\u00a0abcdefgh"}, []caseFinding{{"/sanitized_case/attributes/detail.payload", "bearer_or_basic_credential"}, {"/toml_preview", "bearer_or_basic_credential"}}},
		{"dotted capital I folds to i in Python", map[string]any{"detail.payload": "bas\u0130c abcdefgh"}, []caseFinding{{"/sanitized_case/attributes/detail.payload", "bearer_or_basic_credential"}, {"/toml_preview", "bearer_or_basic_credential"}}},
		{"password only as the TOML key", map[string]any{"detail.password": "hunter22"}, []caseFinding{{"/toml_preview", "raw_password_literal"}}},
		{"every pattern", map[string]any{"detail.payload": "-----BEGIN RSA PRIVATE KEY----- eyJabcdefgh.eyJabcdefgh.abcdefgh AKIAABCDEFGHIJKLMNOP JSESSIONID=abcdef1234 ftp://u:p@h"}, []caseFinding{
			{"/sanitized_case/attributes/detail.payload", "pem_private_key"}, {"/sanitized_case/attributes/detail.payload", "jwt_token"},
			{"/sanitized_case/attributes/detail.payload", "aws_access_key"}, {"/sanitized_case/attributes/detail.payload", "url_userinfo"},
			{"/sanitized_case/attributes/detail.payload", "raw_cookie_assignment"},
			{"/toml_preview", "pem_private_key"}, {"/toml_preview", "jwt_token"}, {"/toml_preview", "aws_access_key"}, {"/toml_preview", "url_userinfo"}, {"/toml_preview", "raw_cookie_assignment"},
		}},
		{"a key left out", map[string]any{"Bearer abcdefgh": "x"}, []caseFinding{}},
		{"redacted already", map[string]any{"detail.payload": "Bearer <REDACTED> and https://<REDACTED>@h"}, []caseFinding{}},
	}
	client := newTestClient(t)
	token := client.login(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Algorithm: "sql_userinput", Severity: "high", Message: "m", Attributes: tc.attributes})
			out := exportCase(t, client, token, id, map[string]any{"kind": "attack", "include_toml": true})
			// scripts/check-case-export-contract.py runs the importer's own
			// scan over each response logged here.
			if encoded, err := json.Marshal(out); err == nil {
				t.Logf("EXPORT_SAMPLE %s", encoded)
			}
			if got := findingsOf(t, out); !slices.Equal(got, tc.want) {
				t.Fatalf("expected findings %v, got %v", tc.want, got)
			}
		})
	}
}

// A case name is the operator's in the importer's slug alphabet, or derived
// from the event id; a hook or algorithm that is not an identifier is left
// out of the case and its message.
func TestExportNamesTheCaseFromItsIdentifiersOnly(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "Bearer abcdefgh", Algorithm: "203.0.113.1 x", Severity: "high", Message: "m"})
	for _, name := range []string{"203.0.113.1", "Upper", "-lead", "trail-", "", "a b", strings.Repeat("a", 81), "naïve"} {
		rec := client.raw(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", token, nil, map[string]any{"kind": "attack", "case_name": name})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"/case_name"`) {
			t.Fatalf("expected case name %q refused at /case_name, got %d %s", name, rec.Code, rec.Body.String())
		}
	}
	for _, name := range []string{"a", "_", "fp_case-2", strings.Repeat("a", 80)} {
		if out := exportCase(t, client, token, id, map[string]any{"kind": "attack", "case_name": name}); out["case_name"] != name {
			t.Fatalf("expected case name %q kept, got %v", name, out["case_name"])
		}
	}
	out := exportCase(t, client, token, id, map[string]any{"kind": "attack"})
	sanitized := objectValue(t, out, "sanitized_case")
	if want := "feedback-attack-" + id; out["case_name"] != want || sanitized["case_name"] != want {
		t.Fatalf("expected the case name %s, got %v", want, out["case_name"])
	}
	if out["hook"] != "" || out["algorithm"] != "" || sanitized["hook"] != "" || sanitized["message"] != "attack case" {
		t.Fatalf("expected the hook and algorithm left out, got %v", out)
	}
	if got, want := stringList(t, out, "redacted_fields"), []string{"/algorithm", "/hook"}; !slices.Equal(got, want) {
		t.Fatalf("expected redacted fields %v, got %v", want, got)
	}
}
