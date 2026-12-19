package storetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type eventSource struct {
	app   control.Application
	env   control.Environment
	agent control.Agent
}

// newEventSource creates an application of its own, so a test's lists see
// only the events it ingests. Its events are hook events unless a test needs
// otherwise: organization-wide attack alert rules that other tests leave in a
// shared database would queue deliveries for attacks.
func newEventSource(t *testing.T, store control.Store, actorID string) eventSource {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Events " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "events-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	return eventSource{app: app, env: env, agent: agent}
}

func (s eventSource) ingest(t *testing.T, store control.Store, event control.SecurityEvent) control.SecurityEvent {
	t.Helper()
	event.ApplicationID, event.EnvironmentID, event.AgentID = s.app.ID, s.env.ID, s.agent.ID
	if event.Type == "" {
		event.Type = "hook"
	}
	ingested, err := store.IngestEvent(t.Context(), event)
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	return ingested
}

// listAll pages through a filter with the given page size.
func listAll(t *testing.T, store control.Store, ctx context.Context, filter control.EventFilter, limit int) []control.SecurityEvent {
	t.Helper()
	var items []control.SecurityEvent
	var after *control.EventCursor
	for range 100 {
		page, err := store.ListEvents(ctx, filter, after, limit)
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		if len(page.Items) > limit {
			t.Fatalf("expected at most %d events a page, got %d", limit, len(page.Items))
		}
		items = append(items, page.Items...)
		if page.Next == nil {
			return items
		}
		after = page.Next
	}
	t.Fatal("paging did not end")
	return nil
}

func eventIDs(events []control.SecurityEvent) []string {
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.ID
	}
	return ids
}

// EventsBrowseNewestFirst checks that a list keeps microseconds, orders
// newest first with ties broken by id, and that following each page's cursor
// visits every event once.
func EventsBrowseNewestFirst(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	source := newEventSource(t, store, actorID)
	base := time.Date(2026, 6, 1, 8, 30, 0, 0, time.UTC)
	// Three events share one millisecond, two of them one microsecond; the
	// nanoseconds below a microsecond are not kept.
	for _, offset := range []time.Duration{1_500, 2_000, 2_000, 3 * time.Millisecond, -time.Second} {
		source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "probe", OccurredAt: base.Add(offset)})
	}
	filter := control.EventFilter{ApplicationID: source.app.ID}
	whole, err := store.ListEvents(t.Context(), filter, nil, control.MaxEventPageSize)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(whole.Items) != 5 || whole.Next != nil {
		t.Fatalf("expected five events on one page, got %d (next %v)", len(whole.Items), whole.Next)
	}
	want := []time.Time{base.Add(3 * time.Millisecond), base.Add(2 * time.Microsecond), base.Add(2 * time.Microsecond), base.Add(time.Microsecond), base.Add(-time.Second)}
	for i, event := range whole.Items {
		if !event.OccurredAt.Equal(want[i]) {
			t.Fatalf("event %d: expected occurred_at %s, got %s", i, want[i].Format(time.RFC3339Nano), event.OccurredAt.Format(time.RFC3339Nano))
		}
		if i > 0 && control.CompareEventsNewestFirst(whole.Items[i-1], event) >= 0 {
			t.Fatalf("events %d and %d are out of order: %s then %s", i-1, i, whole.Items[i-1].ID, event.ID)
		}
		if event.Agent == nil || event.Agent.ID != source.agent.ID || event.Agent.DisplayName() != "events-1" {
			t.Fatalf("expected the reporting agent on %s, got %#v", event.ID, event.Agent)
		}
	}
	if paged := eventIDs(listAll(t, store, t.Context(), filter, 1)); !slices.Equal(paged, eventIDs(whole.Items)) {
		t.Fatalf("paging one by one visited %v, want %v", paged, eventIDs(whole.Items))
	}
	got, err := store.GetEvent(t.Context(), whole.Items[1].ID)
	if err != nil || !got.OccurredAt.Equal(want[1]) {
		t.Fatalf("expected the event with its microseconds, got %#v (%v)", got, err)
	}
	bounded := filter
	bounded.From, bounded.To = base, base.Add(3*time.Millisecond)
	if inWindow := listAll(t, store, t.Context(), bounded, 10); len(inWindow) != 3 {
		t.Fatalf("expected [from, to) to hold three events, got %v", eventIDs(inWindow))
	}
}

// EventFacetsCountWhatTheListSelects checks that facets count exactly the
// events the same filter lists, that reported severities outside the
// vocabulary count as unknown, and that unknown is a filter value.
func EventFacetsCountWhatTheListSelects(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	source := newEventSource(t, store, actorID)
	for _, event := range []control.SecurityEvent{
		{Type: "hook", Hook: "sql", Severity: "critical", Message: "union select", Attributes: map[string]any{"action": "block", "request.uri": "/search?q=1"}},
		{Type: "hook", Hook: "sql", Severity: "warning", Message: "tautology", Attributes: map[string]any{"action": "log"}},
		{Type: "performance", Hook: "command", Severity: "weird", Message: "shell", Attributes: map[string]any{"action": "observe"}},
		{Type: "error", Hook: "command", Severity: "low", Message: "hook fired"},
		{Type: "crash", Message: "agent crashed"},
	} {
		source.ingest(t, store, event)
	}
	for _, filter := range []control.EventFilter{
		{ApplicationID: source.app.ID},
		{ApplicationID: source.app.ID, Types: []string{"hook"}},
		{ApplicationID: source.app.ID, Severities: []string{"unknown"}},
		{ApplicationID: source.app.ID, Severities: []string{"medium", "critical"}},
		{ApplicationID: source.app.ID, Actions: []string{"unknown"}},
		{ApplicationID: source.app.ID, Hook: "command"},
		{ApplicationID: source.app.ID, Search: "SEARCH?Q"},
		{ApplicationID: source.app.ID, Deleted: true},
	} {
		listed := listAll(t, store, t.Context(), filter, control.MaxEventPageSize)
		facets, err := store.EventFacets(t.Context(), filter)
		if err != nil {
			t.Fatalf("facets of %+v: %v", filter, err)
		}
		want := control.EventFacets{Total: len(listed), Types: map[string]int{}, Severities: map[string]int{}, Actions: map[string]int{}, Hooks: map[string]int{}}
		for _, event := range listed {
			want.Types[event.Type]++
			want.Severities[control.EventSeverity(event.Severity)]++
			want.Actions[control.EventAction(event.Attributes)]++
			if event.Hook != "" {
				want.Hooks[event.Hook]++
			}
		}
		if !sameFacets(facets, want) {
			t.Fatalf("facets of %+v\n got: %+v\nwant: %+v", filter, facets, want)
		}
	}
	unknown, err := store.EventFacets(t.Context(), control.EventFilter{ApplicationID: source.app.ID})
	if err != nil {
		t.Fatal(err)
	}
	if unknown.Severities["unknown"] != 2 || unknown.Severities["medium"] != 1 || unknown.Actions["blocked"] != 1 || unknown.Actions["unknown"] != 3 {
		t.Fatalf("expected weird and empty severities as unknown, warning as medium, observe as unknown action; got %+v", unknown)
	}
}

func sameFacets(a, b control.EventFacets) bool {
	nonzero := func(m map[string]int) map[string]int {
		out := map[string]int{}
		for key, count := range m {
			if count != 0 {
				out[key] = count
			}
		}
		return out
	}
	equal := func(x, y map[string]int) bool {
		x, y = nonzero(x), nonzero(y)
		if len(x) != len(y) {
			return false
		}
		for key, count := range x {
			if y[key] != count {
				return false
			}
		}
		return true
	}
	return a.Total == b.Total && equal(a.Types, b.Types) && equal(a.Severities, b.Severities) && equal(a.Actions, b.Actions) && equal(a.Hooks, b.Hooks)
}

// EventRecycleBin checks the batch transitions: each reports the ids it
// changed in request order; restore needs a deleted event that is not purged
// and purge a deleted one; a purged event is gone from every read; and a
// caller's scope bounds every batch.
func EventRecycleBin(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	source := newEventSource(t, store, actorID)
	a := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "a"})
	b := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "b"})
	c := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "c"})
	live := control.EventFilter{ApplicationID: source.app.ID}
	bin := control.EventFilter{ApplicationID: source.app.ID, Deleted: true}
	expectChanged := func(name string, got []string, err error, want ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want == nil {
			want = []string{}
		}
		if got == nil || !slices.Equal(got, want) {
			t.Fatalf("%s: expected changed ids %v, got %#v", name, want, got)
		}
	}
	expectList := func(filter control.EventFilter, want ...string) {
		t.Helper()
		got := eventIDs(listAll(t, store, ctx, filter, 10))
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("list %+v: expected %v, got %v", filter, want, got)
		}
	}

	changed, err := store.DeleteEvents(ctx, actorID, []string{c.ID, "evt_missing", a.ID})
	expectChanged("delete", changed, err, c.ID, a.ID)
	changed, err = store.DeleteEvents(ctx, actorID, []string{a.ID})
	expectChanged("delete again", changed, err)
	expectList(live, b.ID)
	expectList(bin, a.ID, c.ID)
	deleted, err := store.GetEvent(ctx, a.ID)
	if err != nil || deleted.DeletedAt == nil || deleted.DeletedBy == nil || deleted.DeletedBy.UserID != actorID || deleted.DeletedBy.Email == "" {
		t.Fatalf("expected a deleted event naming its deleter, got %#v (%v)", deleted, err)
	}

	changed, err = store.PurgeEvents(ctx, actorID, []string{b.ID, a.ID})
	expectChanged("purge", changed, err, a.ID)
	changed, err = store.RestoreEvents(ctx, actorID, []string{a.ID, c.ID})
	expectChanged("restore", changed, err, c.ID)
	changed, err = store.PurgeEvents(ctx, actorID, []string{a.ID})
	expectChanged("purge again", changed, err)
	changed, err = store.DeleteEvents(ctx, actorID, []string{a.ID})
	expectChanged("delete a purged event", changed, err)
	if _, err := store.GetEvent(ctx, a.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected a purged event to be not found, got %v", err)
	}
	expectList(live, b.ID, c.ID)
	expectList(bin)
	if restored, err := store.GetEvent(ctx, c.ID); err != nil || restored.DeletedAt != nil || restored.DeletedBy != nil || restored.Message != "c" {
		t.Fatalf("expected the restored event as it was, got %#v (%v)", restored, err)
	}

	elsewhere := tenancy.WithScope(ctx, tenancy.Scope{"app_elsewhere"})
	changed, err = store.DeleteEvents(elsewhere, actorID, []string{b.ID})
	expectChanged("delete out of scope", changed, err)
	if _, err := store.GetEvent(elsewhere, b.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected an event outside the scope to be not found, got %v", err)
	}
	if hidden := listAll(t, store, elsewhere, live, 10); len(hidden) != 0 {
		t.Fatalf("expected no events outside the scope, got %v", eventIDs(hidden))
	}
	expectList(live, b.ID, c.ID)
}

// PurgedEventsStayPurgedOnReplay checks that a purged event keeps its batch
// id: an agent replaying the batch it came in is deduplicated against the
// purged event instead of bringing it back.
func PurgedEventsStayPurgedOnReplay(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	source := newEventSource(t, store, actorID)
	batch := []control.SecurityEvent{{
		ID: "client-1", Type: "hook", ApplicationID: source.app.ID, EnvironmentID: source.env.ID, AgentID: source.agent.ID,
		Hook: "sql", Severity: "low", Message: "replayed", OccurredAt: time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC),
	}}
	if result, err := store.IngestEventsBatch(ctx, batch); err != nil || result.Accepted != 1 {
		t.Fatalf("ingest batch: %+v %v", result, err)
	}
	id := control.ScopedBatchEventID(source.app.ID, source.env.ID, source.agent.ID, "client-1")
	if _, err := store.DeleteEvents(ctx, actorID, []string{id}); err != nil {
		t.Fatal(err)
	}
	if purged, err := store.PurgeEvents(ctx, actorID, []string{id}); err != nil || len(purged) != 1 {
		t.Fatalf("purge: %v %v", purged, err)
	}
	result, err := store.IngestEventsBatch(ctx, batch)
	if err != nil || result.Accepted != 0 || result.Deduplicated != 1 {
		t.Fatalf("expected the replay to be deduplicated, got %+v (%v)", result, err)
	}
	if _, err := store.GetEvent(ctx, id); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected the replayed event to stay purged, got %v", err)
	}
	for _, filter := range []control.EventFilter{{ApplicationID: source.app.ID}, {ApplicationID: source.app.ID, Deleted: true}} {
		if got := listAll(t, store, ctx, filter, 10); len(got) != 0 {
			t.Fatalf("expected the replayed event in no list, got %v", eventIDs(got))
		}
	}
	if changed, err := store.RestoreEvents(ctx, actorID, []string{id}); err != nil || len(changed) != 0 {
		t.Fatalf("expected a purged event to stay unrestorable, got %v (%v)", changed, err)
	}
}
