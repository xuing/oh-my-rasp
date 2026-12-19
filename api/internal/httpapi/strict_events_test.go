package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (c *testClient) seedEvent(t *testing.T, event control.SecurityEvent) string {
	t.Helper()
	agent, err := c.store.RegisterAgent(t.Context(), "app_default", "dev-app-secret", control.Agent{EnvironmentID: "env_default", Hostname: "events-1"})
	if err != nil {
		t.Fatal(err)
	}
	event.ApplicationID, event.EnvironmentID, event.AgentID = "app_default", "env_default", agent.ID
	if event.Type == "" {
		event.Type = "attack"
	}
	seeded, err := c.store.IngestEvent(t.Context(), event)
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
	older := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "older", OccurredAt: base})
	newer := client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "newer", OccurredAt: base.Add(time.Microsecond)})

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
	expectField(t, fieldErrors(t, badType), "/type/1", control.FieldInvalidFormat)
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
		ids = append(ids, client.seedEvent(t, control.SecurityEvent{Hook: "sql", Severity: "high", Message: "page", OccurredAt: base.Add(time.Duration(i) * time.Second)}))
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
	expectField(t, fieldErrors(t, repeated), "/ids/1", control.FieldInvalid)
	missing := client.raw(t, http.MethodPost, "/api/v1/events/recycle-bin/delete", token, nil, map[string]any{"ids": []string{b, "evt_missing"}})
	if missing.Code != http.StatusBadRequest {
		t.Fatalf("expected an administrator's batch naming a missing event to be refused with 400, got %d", missing.Code)
	}
	expectField(t, fieldErrors(t, missing), "/ids/1", control.FieldNotFound)
	if live := client.request(t, http.MethodGet, "/api/v1/events", token, nil); !slices.Equal(itemIDs(t, live), []string{b}) {
		t.Fatalf("expected the refused batch to change nothing, got %v live", itemIDs(t, live))
	}
}

// The daemon's dotted request.* and detail.* attributes, sensitive query
// parameters and IP addresses are redacted, and the TOML preview shows the
// same sanitized values as the JSON case. The detection payload keeps the
// address it targeted.
func TestExportEventCaseRedactsRequestDetailAndAddresses(t *testing.T) {
	client := newTestClient(t)
	token := client.login(t)
	id := client.seedEvent(t, control.SecurityEvent{
		Hook: "sql", Algorithm: "sql_userinput", Severity: "high", Message: "tautology",
		Attributes: map[string]any{
			"request.method":    "POST",
			"request.uri":       "/login?user=bob&access_token=tok-uri-1&page=2",
			"request.query":     "q=1%27+OR+1%3D1&api_key=key-query-2&from=198.51.100.77",
			"request.headers":   map[string]any{"X-Forwarded-For": "198.51.100.23", "Accept": "text/html"},
			"detail.payload":    "1' OR '1'='1",
			"detail.password":   "pw-detail-3",
			"detail.target":     "169.254.169.254",
			"client_ip":         "203.0.113.7",
			"peer":              "192.0.2.10:51234",
			"remoteAddr":        "edge-gateway-7",
			"upstreamIPAddress": "lb-3",
			"note":              "line one\nline \"two\"",
		},
	})
	rec := client.raw(t, http.MethodPost, "/api/v1/events/"+id+"/export-case", token, nil, map[string]any{"kind": "attack", "include_toml": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	for _, secret := range []string{"tok-uri-1", "key-query-2", "pw-detail-3", "203.0.113.7", "192.0.2.10", "198.51.100.23", "198.51.100.77", "169.254.169.254", "edge-gateway-7", "lb-3"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("export leaked %q: %s", secret, rec.Body.String())
		}
	}
	var out struct {
		SanitizedCase  map[string]any `json:"sanitized_case"`
		RedactedFields []string       `json:"redacted_fields"`
		TomlPreview    string         `json:"toml_preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	attributes := out.SanitizedCase["attributes"].(map[string]any)
	wantAttributes := map[string]any{
		"request.method":    "POST",
		"request.uri":       "/login?user=bob&access_token=<REDACTED>&page=2",
		"request.query":     "q=1%27+OR+1%3D1&api_key=<REDACTED>&from=<public-4>",
		"request.headers":   map[string]any{"X-Forwarded-For": "<public-3>", "Accept": "text/html"},
		"detail.payload":    "1' OR '1'='1",
		"detail.password":   "<REDACTED>",
		"detail.target":     "<link-local>",
		"client_ip":         "<public-1>",
		"peer":              "<public-2>:51234",
		"remoteAddr":        "<REDACTED>",
		"upstreamIPAddress": "<REDACTED>",
		"note":              "line one\nline \"two\"",
	}
	got, _ := json.Marshal(attributes)
	want, _ := json.Marshal(wantAttributes)
	if string(got) != string(want) {
		t.Fatalf("sanitized attributes\n got: %s\nwant: %s", got, want)
	}
	wantFields := []string{
		"attributes.client_ip", "attributes.detail.password", "attributes.detail.target", "attributes.peer", "attributes.remoteAddr",
		"attributes.request.headers.X-Forwarded-For", "attributes.request.query", "attributes.request.uri",
		"attributes.upstreamIPAddress",
	}
	if !slices.Equal(out.RedactedFields, wantFields) {
		t.Fatalf("expected redacted fields %v, got %v", wantFields, out.RedactedFields)
	}
	for _, line := range []string{
		"[case.request]",
		`method = "POST"`,
		`uri = "/login?user=bob&access_token=<REDACTED>&page=2"`,
		`query = "q=1%27+OR+1%3D1&api_key=<REDACTED>&from=<public-4>"`,
		"[case.detail]",
		`password = "<REDACTED>"`,
		`payload = "1' OR '1'='1"`,
		`target = "<link-local>"`,
		`rule_family = "sql_userinput"`,
		`expect = "match"`,
	} {
		if !slices.Contains(strings.Split(out.TomlPreview, "\n"), line) {
			t.Fatalf("expected TOML line %s in:\n%s", line, out.TomlPreview)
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
	if sanitized["severity"] != "critical" || objectValue(t, sanitized, "attributes")["reported_severity"] != "\tFATAL\t" {
		t.Fatalf("expected the export to read the stored severities, got %v", sanitized)
	}
}
