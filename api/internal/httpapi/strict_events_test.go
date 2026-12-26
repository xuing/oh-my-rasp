package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func (c *testClient) seedEvent(t *testing.T, event control.SecurityEvent) string {
	t.Helper()
	agent, err := storetest.RegisterAgent(t.Context(), c.store, "app_default", "dev-app-secret", control.Agent{EnvironmentID: "env_default", Hostname: "events-1"})
	if err != nil {
		t.Fatal(err)
	}
	event.ApplicationID, event.EnvironmentID, event.AgentID = "app_default", "env_default", agent.ID
	if event.Type == "" {
		event.Type = "attack"
	}
	seeded, err := c.store.IngestEvent(c.agentOf(t, event.ApplicationID), event)
	if err != nil {
		t.Fatal(err)
	}
	return seeded.ID
}

func itemIDs(t *testing.T, page map[string]any) []string {
	t.Helper()
	var ids []string
	for _, item := range arrayValue(t, page, "items") {
		ids = append(ids, item.(map[string]any)["id"].(string))
	}
	return ids
}

func fieldErrors(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	body := rec.Body.Bytes()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, body)
	}
	var decoded struct {
		Error  string           `json:"error"`
		Fields []map[string]any `json:"fields"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.Error != "invalid_request" {
		t.Fatalf("expected an invalid_request body, got %s (%v)", body, err)
	}
	return decoded.Fields
}

func expectField(t *testing.T, fields []map[string]any, path string, code string) {
	t.Helper()
	if len(fields) != 1 || fields[0]["path"] != path || fields[0]["code"] != code {
		t.Fatalf("expected one field error %s %s, got %v", path, code, fields)
	}
}

// The list answers newest first with microsecond timestamps and pages with
// an opaque cursor until the last page, which has none.
func TestListEventsPagesNewestFirstWithMicroseconds(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	base := time.Date(2026, 5, 30, 12, 0, 0, 123_456_000, time.UTC)
	older := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "older", OccurredAt: control.MustEventTime(base)})
	newer := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "newer", OccurredAt: control.MustEventTime(base.Add(time.Microsecond))})

	first := client.request(t, http.MethodGet, "/api/v1/events?application_id=app_default&limit=1", token, nil)
	if ids := itemIDs(t, first); !slices.Equal(ids, []string{newer}) {
		t.Fatalf("expected the newer event first, got %v", ids)
	}
	item := arrayValue(t, first, "items")[0].(map[string]any)
	if item["occurred_at"] != "2026-05-30T12:00:00.123457Z" {
		t.Fatalf("expected microseconds in occurred_at, got %v", item["occurred_at"])
	}
	cursor := stringValue(t, first, "next_cursor")
	second := client.request(t, http.MethodGet, "/api/v1/events?application_id=app_default&limit=1&cursor="+url.QueryEscape(cursor), token, nil)
	if ids := itemIDs(t, second); !slices.Equal(ids, []string{older}) {
		t.Fatalf("expected the older event second, got %v", ids)
	}
	if _, more := second["next_cursor"]; more {
		t.Fatalf("expected the last page without a cursor, got %v", second["next_cursor"])
	}
	detail := client.request(t, http.MethodGet, "/api/v1/events/"+older, token, nil)
	if detail["occurred_at"] != "2026-05-30T12:00:00.123456Z" || objectValue(t, detail, "agent")["display_name"] != "events-1" {
		t.Fatalf("expected the detail with microseconds and its agent, got %v", detail)
	}
}

// An analyst finds what one peer did: the address is on the event's request,
// and the list and its facets take it as a filter in any spelling.
func TestEventsAreFoundByTheirPeer(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	wanted := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "wanted", Attributes: map[string]any{"request.remote_addr": "2001:db8:0:0:0:0:0:1"}})
	client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "other", Attributes: map[string]any{"request.remote_addr": "203.0.113.7"}})

	query := "?application_id=app_default&remote_addr=" + url.QueryEscape("[2001:db8::1]")
	list := client.request(t, http.MethodGet, "/api/v1/events"+query, token, nil)
	if ids := itemIDs(t, list); !slices.Equal(ids, []string{wanted}) {
		t.Fatalf("expected the peer's event alone, got %v", ids)
	}
	if request := objectValue(t, arrayValue(t, list, "items")[0].(map[string]any), "request"); request["remote_addr"] != "2001:db8::1" {
		t.Fatalf("expected the peer on the event's request, got %v", request)
	}
	if facets := client.request(t, http.MethodGet, "/api/v1/events/facets"+query, token, nil); facets["total"] != float64(1) {
		t.Fatalf("expected the facets to count the peer's event alone, got %v", facets)
	}
}

// A person reads which policy judged an event by its name. An id that names no
// policy of the application, another application's included, has none.
func TestEventsNameTheirPolicy(t *testing.T) {
	f := newScopeFixture(t)
	for name, tc := range map[string]struct {
		policyID string
		version  int
		want     any
	}{
		"the application's policy":      {f.ownPolicy, 2, map[string]any{"policy_id": f.ownPolicy, "policy_name": "Policy of app_default", "version": 2.0}},
		"the installation's policy":     {f.orgPolicy, 1, map[string]any{"policy_id": f.orgPolicy, "policy_name": "Policy of the installation", "version": 1.0}},
		"another application's policy":  {f.policy, 1, map[string]any{"policy_id": f.policy, "policy_name": "", "version": 1.0}},
		"an id that names no policy":    {"pol_gone", 3, map[string]any{"policy_id": "pol_gone", "policy_name": "", "version": 3.0}},
		"a policy without its version":  {f.ownPolicy, 0, map[string]any{"policy_id": f.ownPolicy, "policy_name": "Policy of app_default", "version": 0.0}},
		"an event that names no policy": {"", 0, nil},
		"a version without its policy":  {"", 4, nil},
	} {
		id := f.client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: name, PolicyID: tc.policyID, PolicyVersion: tc.version})
		listed := arrayValue(t, f.client.request(t, http.MethodGet, "/api/v1/events?limit=1&q="+url.QueryEscape(name), f.token, nil), "items")[0].(map[string]any)
		read := f.client.request(t, http.MethodGet, "/api/v1/events/"+id, f.token, nil)
		if !reflect.DeepEqual(listed["policy"], tc.want) || !reflect.DeepEqual(read["policy"], tc.want) {
			t.Errorf("%s: listed %v, read %v, want %v", name, listed["policy"], read["policy"], tc.want)
		}
	}
}

// A cursor continues only the filters that issued it: with other filters it
// is refused on /cursor, and so is a malformed one.
func TestListEventsCursorIsBoundToItsFilters(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	for range 2 {
		client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "probe"})
	}
	page := client.request(t, http.MethodGet, "/api/v1/events?type=attack&type=hook&limit=1", token, nil)
	cursor := url.QueryEscape(stringValue(t, page, "next_cursor"))
	if same := client.raw(t, http.MethodGet, "/api/v1/events?type=hook&type=attack&limit=1&cursor="+cursor, token, nil, nil); same.Code != http.StatusOK {
		t.Fatalf("expected the same filters in another order to continue, got %d: %s", same.Code, same.Body.String())
	}
	other := client.raw(t, http.MethodGet, "/api/v1/events?type=attack&limit=1&cursor="+cursor, token, nil, nil)
	expectField(t, fieldErrors(t, other), "/cursor", control.FieldNotAllowed)
	bin := client.raw(t, http.MethodGet, "/api/v1/events?type=attack&type=hook&deleted=true&cursor="+cursor, token, nil, nil)
	expectField(t, fieldErrors(t, bin), "/cursor", control.FieldNotAllowed)
	forged := client.raw(t, http.MethodGet, "/api/v1/events?cursor=bm90LWEtY3Vyc29y", token, nil, nil)
	expectField(t, fieldErrors(t, forged), "/cursor", control.FieldInvalidFormat)
	badType := client.raw(t, http.MethodGet, "/api/v1/events?type=attack&type=nonsense", token, nil, nil)
	expectField(t, fieldErrors(t, badType), "/type/1", control.FieldInvalid)
}

// A cursor is not signed. One whose position was edited continues from that
// position in the same list, one whose filter digest was edited is refused as
// another list's, and one with a member that cannot be a position is invalid.
func TestListEventsCursorTamperingGrantsNothing(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	base := time.Date(2026, 5, 30, 12, 0, 0, 0, time.UTC)
	var ids []string
	for i := range 3 {
		ids = append(ids, client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "page", OccurredAt: control.MustEventTime(base.Add(time.Duration(i) * time.Second))}))
	}
	oldest := ids[0]
	page := client.request(t, http.MethodGet, "/api/v1/events?application_id=app_default&limit=1", token, nil)
	issued, err := base64.RawURLEncoding.DecodeString(stringValue(t, page, "next_cursor"))
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(issued, &members); err != nil {
		t.Fatal(err)
	}
	edited := func(change func(map[string]any)) string {
		copied := maps.Clone(members)
		change(copied)
		raw, err := json.Marshal(copied)
		if err != nil {
			t.Fatal(err)
		}
		return url.QueryEscape(base64.RawURLEncoding.EncodeToString(raw))
	}
	list := func(cursor string) *httptest.ResponseRecorder {
		return client.raw(t, http.MethodGet, "/api/v1/events?application_id=app_default&limit=10&cursor="+cursor, token, nil, nil)
	}

	// Moving the position back to between the oldest event and the next continues from there.
	moved := list(edited(func(m map[string]any) { m["t"] = base.Add(500 * time.Millisecond).UnixMicro(); m["id"] = "evt_edited" }))
	if moved.Code != http.StatusOK {
		t.Fatalf("expected an edited position to continue, got %d: %s", moved.Code, moved.Body.String())
	}
	var continued struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(moved.Body.Bytes(), &continued); err != nil || len(continued.Items) != 1 || continued.Items[0].ID != oldest {
		t.Fatalf("expected the oldest event after the edited position, got %s (%v)", moved.Body.String(), err)
	}
	expectField(t, fieldErrors(t, list(edited(func(m map[string]any) { m["f"] = "AAAAAAAAAAAAAAAA" }))), "/cursor", control.FieldNotAllowed)
	for name, change := range map[string]func(map[string]any){
		"no position":     func(m map[string]any) { delete(m, "t") },
		"zero time":       func(m map[string]any) { m["t"] = time.Time{}.UnixMicro() },
		"empty id":        func(m map[string]any) { m["id"] = "" },
		"unknown version": func(m map[string]any) { m["v"] = 2 },
	} {
		if code := fieldErrors(t, list(edited(change))); len(code) != 1 || code[0]["code"] != control.FieldInvalidFormat {
			t.Fatalf("%s: expected an invalid cursor, got %v", name, code)
		}
	}
}

// What a producer puts under attributes.reported_severity never reaches a
// reader: the reported severity is the one the store kept from the agent's
// own severity field, shown when it differs from the vocabulary's.
func TestEventReportedSeverityCannotBeForgedThroughAttributes(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	forged := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "forged", Attributes: map[string]any{"reported_severity": "catastrophic"}})
	odd := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "FATAL", Message: "odd", Attributes: map[string]any{"reported_severity": "low"}})
	for id, want := range map[string]any{forged: nil, odd: "FATAL"} {
		detail := client.request(t, http.MethodGet, "/api/v1/events/"+id, token, nil)
		attributes, _ := detail["attributes"].(map[string]any)
		got, present := attributes["reported_severity"]
		if want == nil && present || want != nil && got != want {
			t.Fatalf("event %s: expected reported_severity %v, got %v (present %v)", id, want, got, present)
		}
	}
	if severity := client.request(t, http.MethodGet, "/api/v1/events/"+odd, token, nil)["severity"]; severity != "critical" {
		t.Fatalf("expected FATAL to read as critical, got %v", severity)
	}
}

// A severity outside the vocabulary is listed as unknown with the reported
// value kept, is selected by severity=unknown, and is counted as unknown by
// facets, which count the same filters the list applies.
func TestEventSeverityUnknownIsListedFilteredAndCounted(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	weird := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "weird", Message: "odd", Attributes: map[string]any{"action": "block"}})
	client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "warning", Message: "warned"})
	client.seedEvent(t, control.SecurityEvent{Type: "hook", Hook: "command", Severity: "low", Message: "fired"})

	unknown := client.request(t, http.MethodGet, "/api/v1/events?severity=unknown", token, nil)
	if ids := itemIDs(t, unknown); !slices.Equal(ids, []string{weird}) {
		t.Fatalf("expected only the weird event as unknown, got %v", ids)
	}
	item := arrayValue(t, unknown, "items")[0].(map[string]any)
	if item["severity"] != "unknown" || item["action"] != "blocked" || objectValue(t, item, "attributes")["reported_severity"] != "weird" {
		t.Fatalf("expected severity unknown, action blocked and the reported severity, got %v", item)
	}
	facets := client.request(t, http.MethodGet, "/api/v1/events/facets?type=attack", token, nil)
	want := map[string]any{
		"total":       float64(2),
		"by_type":     []any{map[string]any{"key": "attack", "count": float64(2)}},
		"by_severity": []any{map[string]any{"key": "medium", "count": float64(1)}, map[string]any{"key": "unknown", "count": float64(1)}},
		"by_action":   []any{map[string]any{"key": "blocked", "count": float64(1)}, map[string]any{"key": "unknown", "count": float64(1)}},
		"by_hook":     []any{map[string]any{"key": "sql", "count": float64(2)}},
	}
	for key, value := range want {
		got, _ := json.Marshal(facets[key])
		wanted, _ := json.Marshal(value)
		if string(got) != string(wanted) {
			t.Fatalf("facets %s: expected %s, got %s", key, wanted, got)
		}
	}
	if all := client.request(t, http.MethodGet, "/api/v1/events/facets", token, nil); all["total"] != float64(3) {
		t.Fatalf("expected three events without filters, got %v", all["total"])
	}
}

// Delete, restore and purge answer the ids they changed, in request order,
// and refuse a malformed batch on the offending item.
func TestEventBatchesReportTheIdsTheyChanged(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	a := client.seedEvent(t, control.SecurityEvent{Message: "a", Severity: "high"})
	b := client.seedEvent(t, control.SecurityEvent{Message: "b", Severity: "high"})
	batch := func(action string, ids ...string) []any {
		t.Helper()
		return arrayValue(t, client.request(t, http.MethodPost, "/api/v1/events/recycle-bin/"+action, token, map[string]any{"ids": ids}), "ids")
	}
	expect := func(name string, got []any, want ...string) {
		t.Helper()
		gotIDs := make([]string, len(got))
		for i, id := range got {
			gotIDs[i] = id.(string)
		}
		if want == nil {
			want = []string{}
		}
		if !slices.Equal(gotIDs, want) {
			t.Fatalf("%s: expected %v, got %v", name, want, gotIDs)
		}
	}
	expect("delete", batch("delete", b, a), b, a)
	expect("delete again", batch("delete", a))
	if bin := client.request(t, http.MethodGet, "/api/v1/events?deleted=true", token, nil); len(itemIDs(t, bin)) != 2 {
		t.Fatalf("expected both events in the recycle bin, got %v", itemIDs(t, bin))
	}
	deleted := client.request(t, http.MethodGet, "/api/v1/events/"+a, token, nil)
	if objectValue(t, deleted, "deleted_by")["email"] != "admin@ohmyrasp.local" || deleted["deleted_at"] == nil {
		t.Fatalf("expected the deleter and time on a recycled event, got %v", deleted)
	}
	expect("purge", batch("purge", a), a)
	expect("restore", batch("restore", a, b), b)
	if live := client.request(t, http.MethodGet, "/api/v1/events", token, nil); !slices.Equal(itemIDs(t, live), []string{b}) {
		t.Fatalf("expected only the restored event live, got %v", itemIDs(t, live))
	}
	empty := client.raw(t, http.MethodPost, "/api/v1/events/recycle-bin/delete", token, nil, map[string]any{"ids": []string{}})
	expectField(t, fieldErrors(t, empty), "/ids", control.FieldTooShort)
	repeated := client.raw(t, http.MethodPost, "/api/v1/events/recycle-bin/delete", token, nil, map[string]any{"ids": []string{b, b}})
	expectField(t, fieldErrors(t, repeated), "/ids", control.FieldInvalid)
	expect("delete one that is gone too", batch("delete", "evt_missing", b), b)
}

// An event as the daemon reports it exports its request and detail members,
// the detector inputs, as observed, and leaves out the rest; the TOML preview
// shows the same members.
func TestExportEventCaseKeepsTheDaemonsInputsAndLeavesOutTheRest(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	inputs := map[string]any{
		"request.method":  "POST",
		"request.uri":     "/login?user=bob&access_token=tok-uri-1&page=2",
		"request.query":   "q=1%27+OR+1%3D1&api_key=key-query-2&from=198.51.100.77",
		"detail.payload":  "1' OR '1'='1",
		"detail.password": "pw-detail-3",
		"detail.target":   "169.254.169.254",
	}
	attributes := map[string]any{
		"request.headers":     map[string]any{"X-Forwarded-For": "198.51.100.23", "Accept": "text/html"},
		"action":              "block",
		"confidence":          float64(95),
		"client_ip":           "203.0.113.7",
		"request.remote_addr": "192.0.2.99",
		"request":             map[string]any{"remote_addr": "192.0.2.98"},
		"peer":                "192.0.2.10:51234",
		"remoteAddr":          "edge-gateway-7",
		"upstreamIPAddress":   "lb-3",
		"note":                "line one\nline \"two\"",
	}
	maps.Copy(attributes, inputs)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Algorithm: "sql_userinput", Severity: "high", Message: "tautology", Attributes: attributes})
	out := exportCase(t, client, token, id, map[string]any{"kind": "attack", "include_toml": true})
	for _, secret := range []string{"203.0.113.7", "192.0.2.10", "192.0.2.99", "192.0.2.98", "198.51.100.23", "edge-gateway-7", "lb-3", "line one"} {
		encoded, _ := json.Marshal(out)
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("export leaked %q: %s", secret, encoded)
		}
	}
	if got := objectValue(t, objectValue(t, out, "sanitized_case"), "attributes"); !reflect.DeepEqual(got, inputs) {
		t.Fatalf("sanitized attributes\n got: %v\nwant: %v", got, inputs)
	}
	wantVerbatim := []string{
		"/attributes/detail.password", "/attributes/detail.payload", "/attributes/detail.target",
		"/attributes/request.method", "/attributes/request.query", "/attributes/request.uri",
	}
	if got := stringList(t, out, "verbatim_fields"); !slices.Equal(got, wantVerbatim) {
		t.Fatalf("expected verbatim fields %v, got %v", wantVerbatim, got)
	}
	wantRedacted := []string{"/attributes"}
	if got := stringList(t, out, "redacted_fields"); !slices.Equal(got, wantRedacted) {
		t.Fatalf("expected redacted fields %v, got %v", wantRedacted, got)
	}
	preview := strings.Split(stringValue(t, out, "toml_preview"), "\n")
	for _, line := range []string{
		"[case.request]",
		`method = "POST"`,
		`uri = "/login?user=bob&access_token=tok-uri-1&page=2"`,
		`query = "q=1%27+OR+1%3D1&api_key=key-query-2&from=198.51.100.77"`,
		"[case.detail]",
		`password = "pw-detail-3"`,
		`payload = "1' OR '1'='1"`,
		`target = "169.254.169.254"`,
		`rule_family = "query_grammar"`,
		`expect = "match"`,
		`note = "attack case for rule query_grammar on hook sql"`,
	} {
		if !slices.Contains(preview, line) {
			t.Fatalf("expected TOML line %s in:\n%s", line, strings.Join(preview, "\n"))
		}
	}
}

// A recycled event can still be exported; a purged one is gone.
func TestExportEventCaseServesRecycledButNotPurgedEvents(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "recycled"})
	client.request(t, http.MethodPost, "/api/v1/events/recycle-bin/delete", token, map[string]any{"ids": []string{id}})
	if rec := client.raw(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", token, nil, map[string]any{"kind": "benign"}); rec.Code != http.StatusOK {
		t.Fatalf("expected a recycled event to export, got %d: %s", rec.Code, rec.Body.String())
	}
	client.request(t, http.MethodPost, "/api/v1/events/recycle-bin/purge", token, map[string]any{"ids": []string{id}})
	rec := client.raw(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", token, nil, map[string]any{"kind": "benign"})
	assertErrorBody(t, rec, http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	if rec := client.raw(t, http.MethodGet, "/api/v1/events/"+id, token, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected a purged event to be not found, got %d", rec.Code)
	}
}

// An event time outside what stores keep is refused at both ingest edges; a
// list bounded by the last nanosecond of the year 9999 still pages.
func TestEventTimesAreCheckedAtIngestAndBoundsPageToTheEnd(t *testing.T) {
	client := newTestClient(t)
	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default", "hostname": "times-1", "runtime": "java", "version": "1.0.0",
	})
	agentID := stringValue(t, agent, "id")
	late := "9999-12-31T23:00:00-05:00"
	batch := client.raw(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": agentID,
		"events": []map[string]any{
			{"client_event_id": "late", "type": "attack", "severity": "high", "message": "too late", "occurred_at": late},
			{"client_event_id": "ok-1", "type": "attack", "severity": "high", "message": "in range", "occurred_at": "9999-12-31T23:59:59.999999999Z"},
			{"client_event_id": "ok-2", "type": "attack", "severity": "high", "message": "in range", "occurred_at": "2026-06-01T09:00:00Z"},
		},
	})
	var body map[string]any
	if err := json.Unmarshal(batch.Body.Bytes(), &body); err != nil || batch.Code != http.StatusAccepted {
		t.Fatalf("batch: %d %s", batch.Code, batch.Body.String())
	}
	rejected := arrayValue(t, body, "rejected")
	if body["accepted"] != float64(2) || len(rejected) != 1 || rejected[0].(map[string]any)["code"] != "invalid_occurred_at" || rejected[0].(map[string]any)["index"] != float64(0) {
		t.Fatalf("expected the late event rejected as invalid_occurred_at, got %s", batch.Body.String())
	}
	single := client.raw(t, http.MethodPost, "/api/v1/events/attack", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": agentID,
		"severity": "high", "message": "too late", "occurred_at": late,
	})
	if single.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a single event out of range, got %d %s", single.Code, single.Body.String())
	}
	expectField(t, fieldErrors(t, single), "/occurred_at", control.FieldOutOfRange)

	token := client.login(t)
	first := client.request(t, http.MethodGet, "/api/v1/events?limit=1&to=9999-12-31T23:59:59.999999999Z", token, nil)
	next, _ := first["next_cursor"].(string)
	if len(itemIDs(t, first)) != 1 || next == "" {
		t.Fatalf("expected a first page with a next cursor, got %v", first)
	}
	second := client.request(t, http.MethodGet, "/api/v1/events?limit=1&to=9999-12-31T23:59:59.999999999Z&cursor="+next, token, nil)
	if len(itemIDs(t, second)) != 1 || itemIDs(t, second)[0] == itemIDs(t, first)[0] {
		t.Fatalf("expected the second page to continue, got %v after %v", second, first)
	}
}

// A severity is read once, at ingest, with white space trimmed as Go trims
// it: the agent gets back what it reported, and the console, filters and
// counts all read the same severity.
func TestEventSeverityIsReadOnceForEveryReader(t *testing.T) {
	client := newTestClient(t)
	agent := client.requestWithHeaders(t, http.MethodPost, "/api/v1/agents/register", defaultAppHeaders(), map[string]any{
		"environment_id": "env_default", "hostname": "severity-1", "runtime": "java", "version": "1.0.0",
	})
	agentID := stringValue(t, agent, "id")
	single := client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/attack", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": agentID,
		"severity": "\tFATAL\t", "message": "single", "attributes": map[string]any{"reported_severity": "low"},
	})
	if single["severity"] != "\tFATAL\t" {
		t.Fatalf("expected the agent to get back the severity it reported, got %q", single["severity"])
	}
	client.raw(t, http.MethodPost, "/api/v1/events/batch", "", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "environment_id": "env_default", "agent_id": agentID,
		"events": []map[string]any{{"client_event_id": "padded", "type": "attack", "severity": "\u00a0Fatal\u2003", "message": "batch"}},
	})
	token := client.login(t)
	listed := client.request(t, http.MethodGet, "/api/v1/events?severity=critical", token, nil)
	if len(itemIDs(t, listed)) != 2 {
		t.Fatalf("expected both events listed as critical, got %v", listed)
	}
	for _, item := range arrayValue(t, listed, "items") {
		event := item.(map[string]any)
		attributes, _ := event["attributes"].(map[string]any)
		if event["severity"] != "critical" || (attributes["reported_severity"] != "\tFATAL\t" && attributes["reported_severity"] != "\u00a0Fatal\u2003") {
			t.Fatalf("expected critical with the reported severity beside it, got %v", event)
		}
	}
	facets := client.request(t, http.MethodGet, "/api/v1/events/facets", token, nil)
	if bySeverity := arrayValue(t, facets, "by_severity"); len(bySeverity) != 1 || bySeverity[0].(map[string]any)["key"] != "critical" || bySeverity[0].(map[string]any)["count"] != float64(2) {
		t.Fatalf("expected the counts to read critical twice and nothing else, got %v", facets)
	}
	id := stringValue(t, single, "id")
	exported := client.request(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", token, map[string]any{"kind": "attack"})
	sanitized := objectValue(t, exported, "sanitized_case")
	if sanitized["severity"] != "critical" || !slices.Equal(stringList(t, exported, "redacted_fields"), []string{"/attributes"}) {
		t.Fatalf("expected the export to read the stored severity and leave the reported one out, got %v", exported)
	}
}

// What an application did by itself reaches the console as a hook event, found
// by its type and message, and counts as no attack: not in the threats the
// console opens on, the overview, or an alert on attacks.
func TestObservationsAreListedAndCountAsNoAttack(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	app, envID := client.createApplication(t, "Reports")
	headers := appHeaders(app.ID, app.Secret)
	agentID := client.registerAgent(t, headers, envID, "reports-1")
	onAttacks := client.createAlertRule(t, control.AlertRule{ApplicationID: app.ID, Name: "Attacks", Enabled: true, EventType: "attack", Severity: "low", Target: "https://alerts.example.test/hook"})
	report := client.requestWithHeaders(t, http.MethodPost, "/api/v1/events/batch", headers, map[string]any{
		"application_id": app.ID, "environment_id": envID, "agent_id": agentID,
		"events": []any{map[string]any{
			"client_event_id": "evt_observed", "type": "hook", "hook": "writeFile", "algorithm": "writeFile_script", "severity": "low",
			"message": "Class loader opened a module cache destination", "occurred_at": time.Now().UTC().Format(time.RFC3339),
			"attributes": map[string]any{"action": "observe", "confidence": 90, "detail.decision_basis": "module_cache_class"},
		}},
	})
	if report["accepted"] != float64(1) {
		t.Fatalf("expected the observation stored, got %v", report)
	}

	attacks := client.request(t, http.MethodGet, "/api/v1/events?type=attack&application_id="+app.ID, token, nil)
	if items := arrayValue(t, attacks, "items"); len(items) != 0 {
		t.Fatalf("expected no attack listed, got %v", items)
	}
	overview := client.request(t, http.MethodGet, "/api/v1/analytics/overview?application_id="+app.ID, token, nil)
	if total := objectValue(t, overview, "attacks")["total"]; total != float64(0) || overview["errors"] != float64(0) {
		t.Fatalf("expected nothing counted in the overview, got %v", overview)
	}
	if sent := client.countAlertDeliveries(t, onAttacks); sent != 0 {
		t.Fatalf("expected no alert, got %d", sent)
	}

	observed := arrayValue(t, client.request(t, http.MethodGet, "/api/v1/events?type=hook&application_id="+app.ID, token, nil), "items")
	if len(observed) != 1 {
		t.Fatalf("expected the observation listed as a hook event, got %v", observed)
	}
	event := observed[0].(map[string]any)
	if event["message"] != "Class loader opened a module cache destination" || event["severity"] != "low" || event["action"] != "unknown" {
		t.Fatalf("expected the observation as reported, got %v", event)
	}
}

// A bound of the zero time is a bound: up to year 1 there is no event, so the
// request is refused as any end before the first event time is, and does not
// list everything as a request without the bound does.
func TestEventBoundOfTheZeroTimeIsABound(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "m"})
	const query = "/api/v1/events?application_id=app_default&"
	for _, path := range []string{query, "/api/v1/events/facets?application_id=app_default&"} {
		expectField(t, fieldErrors(t, client.raw(t, http.MethodGet, path+"to=0001-01-01T00:00:00Z", token, nil, nil)), "/to", control.FieldOutOfRange)
	}
	from := client.request(t, http.MethodGet, query+"from=0001-01-01T00:00:00Z", token, nil)
	if ids := itemIDs(t, from); !slices.Equal(ids, []string{id}) {
		t.Fatalf("expected a start before every event to list it, got %v", ids)
	}
}
