package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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
// is refused on /cursor, and so is a cursor the server never issued.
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
}
