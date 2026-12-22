package postgres

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type eventSource struct {
	app   control.Application
	env   control.Environment
	agent control.Agent
}

// newEventSource creates an application of its own, so a test's lists see
// only the events it ingests. Its events are hook events unless a test needs
// otherwise: attack alert rules of every application that other tests leave
// in a shared database would queue deliveries for attacks.
func newEventSource(t *testing.T, store control.Store, admin storetest.Actor) eventSource {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Events " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := store.RegisterAgent(storetest.AsAgentOf(t, store, app), control.Agent{EnvironmentID: env.ID, Hostname: "events-1", Version: "1.0.0"})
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
	ingested, err := store.IngestEvent(storetest.AsAgentOf(t, store, s.app), event)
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

// TestPostgresStoreBrowsesEventsNewestFirst checks that a list keeps
// microseconds, orders newest first with ties broken by id, and that following
// each page's cursor visits every event once.
func TestPostgresStoreBrowsesEventsNewestFirst(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	source := newEventSource(t, store, admin)
	base := time.Date(2026, 6, 1, 8, 30, 0, 0, time.UTC)
	// Three events share one millisecond, two of them one microsecond; the
	// nanoseconds below a microsecond are not kept.
	for _, offset := range []time.Duration{1_500, 2_000, 2_000, 3 * time.Millisecond, -time.Second} {
		source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "probe", OccurredAt: storetest.EventTime(base.Add(offset))})
	}
	filter := control.EventFilter{ApplicationID: source.app.ID}
	whole, err := store.ListEvents(admin.In(t.Context()), filter, nil, control.MaxEventPageSize)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(whole.Items) != 5 || whole.Next != nil {
		t.Fatalf("expected five events on one page, got %d (next %v)", len(whole.Items), whole.Next)
	}
	want := []time.Time{base.Add(3 * time.Millisecond), base.Add(2 * time.Microsecond), base.Add(2 * time.Microsecond), base.Add(time.Microsecond), base.Add(-time.Second)}
	for i, event := range whole.Items {
		if !event.OccurredAt.Equal(storetest.EventTime(want[i])) {
			t.Fatalf("event %d: expected occurred_at %s, got %s", i, want[i].Format(time.RFC3339Nano), event.OccurredAt.Time().Format(time.RFC3339Nano))
		}
		if i > 0 && whole.Items[i-1].OccurredAt.Equal(event.OccurredAt) && whole.Items[i-1].ID <= event.ID {
			t.Fatalf("events %d and %d are out of order: %s then %s", i-1, i, whole.Items[i-1].ID, event.ID)
		}
		if event.Agent == nil || event.Agent.ID != source.agent.ID || event.Agent.DisplayName() != "events-1" {
			t.Fatalf("expected the reporting agent on %s, got %#v", event.ID, event.Agent)
		}
	}
	if paged := eventIDs(listAll(t, store, admin.In(t.Context()), filter, 1)); !slices.Equal(paged, eventIDs(whole.Items)) {
		t.Fatalf("paging one by one visited %v, want %v", paged, eventIDs(whole.Items))
	}
	got, err := store.GetEvent(admin.In(t.Context()), whole.Items[1].ID)
	if err != nil || !got.OccurredAt.Equal(storetest.EventTime(want[1])) {
		t.Fatalf("expected the event with its microseconds, got %#v (%v)", got, err)
	}
	bounded := filter
	bounded.From, bounded.To = storetest.EventTime(base), storetest.EventTime(base.Add(3*time.Millisecond))
	if inWindow := listAll(t, store, admin.In(t.Context()), bounded, 10); len(inWindow) != 3 {
		t.Fatalf("expected [from, to) to hold three events, got %v", eventIDs(inWindow))
	}
}

// TestPostgresStoreEventFacetsCountWhatTheListSelects checks, against counts
// written out by hand for a fixture with a populated recycle bin, what every
// filter lists and counts: reported severities outside the vocabulary count as
// unknown, unknown is a filter value, filters combine, and the recycle bin is
// its own list.
func TestPostgresStoreEventFacetsCountWhatTheListSelects(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	source := newEventSource(t, store, admin)
	var recycled []string
	for _, fixture := range []struct {
		event   control.SecurityEvent
		recycle bool
	}{
		{control.SecurityEvent{Type: "hook", Hook: "sql", Severity: "critical", Message: "union select", Attributes: map[string]any{"action": "block", "request.uri": "/search?q=1", "request.remote_addr": "2001:db8:0:0:0:0:0:1"}}, false},
		{control.SecurityEvent{Type: "hook", Hook: "sql", Severity: "warning", Message: "tautology", Attributes: map[string]any{"action": "log"}}, false},
		{control.SecurityEvent{Type: "performance", Hook: "command", Severity: "weird", Message: "shell", Attributes: map[string]any{"action": "observe"}}, false},
		{control.SecurityEvent{Type: "error", Hook: "command", Severity: "low", Message: "hook fired"}, false},
		{control.SecurityEvent{Type: "crash", Message: "agent crashed"}, false},
		{control.SecurityEvent{Type: "hook", Hook: "sql", Severity: "FATAL", Message: "recycled fatal", Attributes: map[string]any{"action": "block", "request": map[string]any{"remote_addr": "2001:db8::1"}}}, true},
		{control.SecurityEvent{Type: "error", Hook: "SQL", Severity: "info", Message: "recycled hook", Attributes: map[string]any{"action": "log"}}, true},
	} {
		ingested := source.ingest(t, store, fixture.event)
		if fixture.recycle {
			recycled = append(recycled, ingested.ID)
		}
	}
	if changed, err := store.DeleteEvents(admin.In(t.Context()), recycled); err != nil || len(changed) != 2 {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	counts := func(pairs ...any) map[string]int {
		out := map[string]int{}
		for i := 0; i < len(pairs); i += 2 {
			out[pairs[i].(string)] = pairs[i+1].(int)
		}
		return out
	}
	inApp := func(f control.EventFilter) control.EventFilter { f.ApplicationID = source.app.ID; return f }
	for _, tc := range []struct {
		name     string
		filter   control.EventFilter
		messages []string
		facets   control.EventFacets
	}{
		{"every live event", inApp(control.EventFilter{}),
			[]string{"agent crashed", "hook fired", "shell", "tautology", "union select"},
			control.EventFacets{Total: 5, Types: counts("hook", 2, "performance", 1, "error", 1, "crash", 1), Severities: counts("critical", 1, "medium", 1, "unknown", 2, "low", 1),
				Actions: counts("blocked", 1, "logged", 1, "unknown", 3), Hooks: counts("sql", 2, "command", 2)}},
		{"one type", inApp(control.EventFilter{Types: []string{"hook"}}),
			[]string{"tautology", "union select"},
			control.EventFacets{Total: 2, Types: counts("hook", 2), Severities: counts("critical", 1, "medium", 1), Actions: counts("blocked", 1, "logged", 1), Hooks: counts("sql", 2)}},
		{"unknown severity", inApp(control.EventFilter{Severities: []string{"unknown"}}),
			[]string{"agent crashed", "shell"},
			control.EventFacets{Total: 2, Types: counts("performance", 1, "crash", 1), Severities: counts("unknown", 2), Actions: counts("unknown", 2), Hooks: counts("command", 1)}},
		{"two severities", inApp(control.EventFilter{Severities: []string{"medium", "critical"}}),
			[]string{"tautology", "union select"},
			control.EventFacets{Total: 2, Types: counts("hook", 2), Severities: counts("critical", 1, "medium", 1), Actions: counts("blocked", 1, "logged", 1), Hooks: counts("sql", 2)}},
		{"unknown action", inApp(control.EventFilter{Actions: []string{"unknown"}}),
			[]string{"agent crashed", "hook fired", "shell"},
			control.EventFacets{Total: 3, Types: counts("performance", 1, "error", 1, "crash", 1), Severities: counts("unknown", 2, "low", 1), Actions: counts("unknown", 3), Hooks: counts("command", 2)}},
		{"one hook", inApp(control.EventFilter{Hook: "command"}),
			[]string{"hook fired", "shell"},
			control.EventFacets{Total: 2, Types: counts("performance", 1, "error", 1), Severities: counts("unknown", 1, "low", 1), Actions: counts("unknown", 2), Hooks: counts("command", 2)}},
		{"search of the request uri", inApp(control.EventFilter{Search: "SEARCH?Q"}),
			[]string{"union select"},
			control.EventFacets{Total: 1, Types: counts("hook", 1), Severities: counts("critical", 1), Actions: counts("blocked", 1), Hooks: counts("sql", 1)}},
		{"search of the peer's address", inApp(control.EventFilter{Search: "2001:DB8"}),
			[]string{"union select"},
			control.EventFacets{Total: 1, Types: counts("hook", 1), Severities: counts("critical", 1), Actions: counts("blocked", 1), Hooks: counts("sql", 1)}},
		{"one peer", inApp(control.EventFilter{RemoteAddr: "[2001:db8::1]"}),
			[]string{"union select"},
			control.EventFacets{Total: 1, Types: counts("hook", 1), Severities: counts("critical", 1), Actions: counts("blocked", 1), Hooks: counts("sql", 1)}},
		{"one peer in the recycle bin", inApp(control.EventFilter{RemoteAddr: "2001:db8::1", Deleted: true}),
			[]string{"recycled fatal"},
			control.EventFacets{Total: 1, Types: counts("hook", 1), Severities: counts("critical", 1), Actions: counts("blocked", 1), Hooks: counts("sql", 1)}},
		{"filters combined", inApp(control.EventFilter{Types: []string{"hook", "error"}, Actions: []string{"unknown"}}),
			[]string{"hook fired"},
			control.EventFacets{Total: 1, Types: counts("error", 1), Severities: counts("low", 1), Actions: counts("unknown", 1), Hooks: counts("command", 1)}},
		{"the recycle bin", inApp(control.EventFilter{Deleted: true}),
			[]string{"recycled fatal", "recycled hook"},
			control.EventFacets{Total: 2, Types: counts("hook", 1, "error", 1), Severities: counts("critical", 1, "info", 1), Actions: counts("blocked", 1, "logged", 1), Hooks: counts("sql", 1, "SQL", 1)}},
		{"the recycle bin by severity", inApp(control.EventFilter{Deleted: true, Severities: []string{"critical"}}),
			[]string{"recycled fatal"},
			control.EventFacets{Total: 1, Types: counts("hook", 1), Severities: counts("critical", 1), Actions: counts("blocked", 1), Hooks: counts("sql", 1)}},
		{"a hook compared exactly", inApp(control.EventFilter{Deleted: true, Hook: "SQL"}),
			[]string{"recycled hook"},
			control.EventFacets{Total: 1, Types: counts("error", 1), Severities: counts("info", 1), Actions: counts("logged", 1), Hooks: counts("SQL", 1)}},
		{"nothing", inApp(control.EventFilter{Types: []string{"crash"}, Hook: "sql"}), nil,
			control.EventFacets{Types: counts(), Severities: counts(), Actions: counts(), Hooks: counts()}},
	} {
		var err error
		if tc.filter, err = tc.filter.Normalize(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		listed := listAll(t, store, admin.In(t.Context()), tc.filter, control.MaxEventPageSize)
		var messages []string
		for _, event := range listed {
			messages = append(messages, event.Message)
		}
		slices.Sort(messages)
		if !slices.Equal(messages, tc.messages) {
			t.Fatalf("%s: expected the list %v, got %v", tc.name, tc.messages, messages)
		}
		facets, err := store.EventFacets(admin.In(t.Context()), tc.filter)
		if err != nil {
			t.Fatalf("%s: facets: %v", tc.name, err)
		}
		if !sameFacets(facets, tc.facets) {
			t.Fatalf("%s: facets\n got: %+v\nwant: %+v", tc.name, facets, tc.facets)
		}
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

// TestPostgresStoreEventRecycleBin checks the batch transitions: each reports
// the ids it changed in request order; restore needs a deleted event that is
// not purged and purge a deleted one; a purged event is gone from every read;
// and a caller's scope bounds every batch.
func TestPostgresStoreEventRecycleBin(t *testing.T) {
	store, _ := openIsolatedStore(t, time.Now)
	admin := storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
	ctx := admin.In(t.Context())
	source := newEventSource(t, store, admin)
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

	changed, err := store.DeleteEvents(admin.In(ctx), []string{c.ID, a.ID})
	expectChanged("delete", changed, err, c.ID, a.ID)
	changed, err = store.DeleteEvents(admin.In(ctx), []string{a.ID})
	expectChanged("delete again", changed, err)
	expectList(live, b.ID)
	expectList(bin, a.ID, c.ID)
	deleted, err := store.GetEvent(ctx, a.ID)
	if err != nil || deleted.DeletedAt == nil || deleted.DeletedBy == nil || *deleted.DeletedBy != control.UserActor(admin.User.ID, admin.User.Email, admin.User.Name) {
		t.Fatalf("expected a deleted event naming its deleter, got %#v (%v)", deleted, err)
	}

	changed, err = store.PurgeEvents(admin.In(ctx), []string{b.ID, a.ID})
	expectChanged("purge", changed, err, a.ID)
	changed, err = store.RestoreEvents(admin.In(ctx), []string{a.ID, c.ID})
	expectChanged("restore", changed, err, c.ID)
	changed, err = store.PurgeEvents(admin.In(ctx), []string{a.ID})
	expectChanged("purge again", changed, err)
	changed, err = store.DeleteEvents(admin.In(ctx), []string{a.ID})
	expectChanged("delete a purged event", changed, err)
	if _, err := store.GetEvent(ctx, a.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected a purged event to be not found, got %v", err)
	}
	expectList(live, b.ID, c.ID)
	expectList(bin)
	if restored, err := store.GetEvent(ctx, c.ID); err != nil || restored.DeletedAt != nil || restored.DeletedBy != nil || restored.Message != "c" {
		t.Fatalf("expected the restored event as it was, got %#v (%v)", restored, err)
	}

	stranger := scopedOperator(t, store, admin, "stranger", newEventSource(t, store, admin).app.ID)
	_, err = store.DeleteEvents(stranger.In(ctx), []string{b.ID})
	if !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("expected an operator of another application to be refused, got %v", err)
	}
	elsewhere := tenancy.WithScope(ctx, tenancy.Only("app_elsewhere"))
	if _, err := store.GetEvent(elsewhere, b.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected an event outside the scope to be not found, got %v", err)
	}
	if hidden := listAll(t, store, elsewhere, live, 10); len(hidden) != 0 {
		t.Fatalf("expected no events outside the scope, got %v", eventIDs(hidden))
	}
	expectList(live, b.ID, c.ID)
}

// scopedOperator creates a user who may see only the applications named.
func scopedOperator(t *testing.T, store control.Store, admin storetest.Actor, name string, applicationIDs ...string) storetest.Actor {
	t.Helper()
	email := name + "-" + control.NewID("u") + "@example.test"
	_, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Email: email, Name: name, Password: "operator-password-1",
		Roles: []control.Role{control.RoleSecurityEngineer}, Access: control.UserAccess{Mode: control.AccessSelected, ApplicationIDs: applicationIDs},
	})
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	return storetest.SignIn(t, store, email, "operator-password-1")
}

// TestPostgresStorePurgedEventsStayPurgedOnReplay checks that a purged event
// keeps its batch id: an agent replaying the batch it came in is deduplicated
// against the purged event instead of bringing it back.
func TestPostgresStorePurgedEventsStayPurgedOnReplay(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	ctx := admin.In(t.Context())
	source := newEventSource(t, store, admin)
	batch := []control.SecurityEvent{{
		ID: "client-1", Type: "hook", ApplicationID: source.app.ID, EnvironmentID: source.env.ID, AgentID: source.agent.ID,
		Hook: "sql", Severity: "low", Message: "replayed", OccurredAt: storetest.EventTime(time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)),
	}}
	if result, err := store.IngestEventsBatch(storetest.AsAgentOf(t, store, source.app), batch); err != nil || result.Accepted != 1 {
		t.Fatalf("ingest batch: %+v %v", result, err)
	}
	id := control.ScopedBatchEventID(source.app.ID, source.env.ID, source.agent.ID, "client-1")
	if _, err := store.DeleteEvents(admin.In(ctx), []string{id}); err != nil {
		t.Fatal(err)
	}
	if purged, err := store.PurgeEvents(admin.In(ctx), []string{id}); err != nil || len(purged) != 1 {
		t.Fatalf("purge: %v %v", purged, err)
	}
	result, err := store.IngestEventsBatch(storetest.AsAgentOf(t, store, source.app), batch)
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
	if changed, err := store.RestoreEvents(admin.In(ctx), []string{id}); err != nil || len(changed) != 0 {
		t.Fatalf("expected a purged event to stay unrestorable, got %v (%v)", changed, err)
	}
}

// TestPostgresStoreCleanupDeletesTheEventsItSelects checks what maintenance
// cleanup does to events: it deletes every event before the cutoff, purged or
// not, so none is listed or found again and a replay of one is a new event.
func TestPostgresStoreCleanupDeletesTheEventsItSelects(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	ctx := admin.In(t.Context())
	source := newEventSource(t, store, admin)
	old := control.MustEventTime(time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC))
	batch := []control.SecurityEvent{
		{ID: "old", OccurredAt: old},
		{ID: "recycled", OccurredAt: old.Add(time.Minute)},
		{ID: "recent", OccurredAt: control.MustEventTime(old.Time().AddDate(0, 2, 0))},
	}
	ids := map[string]string{}
	for i := range batch {
		batch[i].Type, batch[i].Hook, batch[i].Severity, batch[i].Message = "hook", "sql", "low", "cleanup "+batch[i].ID
		batch[i].ApplicationID, batch[i].EnvironmentID, batch[i].AgentID = source.app.ID, source.env.ID, source.agent.ID
		ids[batch[i].ID] = control.ScopedBatchEventID(source.app.ID, source.env.ID, source.agent.ID, batch[i].ID)
	}
	reporting := storetest.AsAgentOf(t, store, source.app)
	if result, err := store.IngestEventsBatch(reporting, batch); err != nil || result.Accepted != 3 {
		t.Fatalf("ingest batch: %+v %v", result, err)
	}
	if _, err := store.DeleteEvents(ctx, []string{ids["recycled"]}); err != nil {
		t.Fatal(err)
	}
	if purged, err := store.PurgeEvents(ctx, []string{ids["recycled"]}); err != nil || len(purged) != 1 {
		t.Fatalf("purge: %v %v", purged, err)
	}
	request := control.MaintenanceCleanupRequest{Before: old.Time().AddDate(0, 1, 0), ApplicationID: source.app.ID, IncludeEvents: true, DryRun: true}
	if report, err := store.MaintenanceCleanup(ctx, request); err != nil || report.Counts.Events != 2 {
		t.Fatalf("expected a dry run to count both events it selects, got %v (%v)", report.Counts, err)
	}
	request.DryRun, request.Confirmation = false, control.CleanupConfirmation
	for round, want := range []int{2, 0} {
		report, err := store.MaintenanceCleanup(ctx, request)
		if err != nil || report.Counts.Events != want {
			t.Fatalf("cleanup %d: expected %d events deleted, got %v (%v)", round+1, want, report.Counts, err)
		}
	}
	if _, err := store.GetEvent(ctx, ids["old"]); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("expected cleanup to delete the old event, got %v", err)
	}
	if got := listAll(t, store, ctx, control.EventFilter{ApplicationID: source.app.ID, Deleted: true}, 10); len(got) != 0 {
		t.Fatalf("expected deleted events in no list, got %v", eventIDs(got))
	}
	if got := eventIDs(listAll(t, store, ctx, control.EventFilter{ApplicationID: source.app.ID}, 10)); !slices.Equal(got, []string{ids["recent"]}) {
		t.Fatalf("expected only the recent event left, got %v", got)
	}
	if result, err := store.IngestEventsBatch(reporting, batch[:2]); err != nil || result.Accepted != 2 {
		t.Fatalf("expected replays of deleted events accepted as new events, got %+v (%v)", result, err)
	}
}

// TestPostgresStoreEventBatchesAreJudgedAgainstTheActorAsTheyAre checks that a
// batch is refused as a whole when the actor, as they are when the change is
// made, may not change every event in it: an application deleted since the edge
// authorized the request, an event that has vanished, an actor who is gone or
// disabled. Ids that name no event refuse the batch for an actor who sees every
// application too, naming each such id.
func TestPostgresStoreEventBatchesAreJudgedAgainstTheActorAsTheyAre(t *testing.T) {
	store, _ := openIsolatedStore(t, time.Now)
	admin := storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
	ctx := admin.In(t.Context())
	own, doomed := newEventSource(t, store, admin), newEventSource(t, store, admin)
	ownEvents := []string{
		own.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "own 1"}).ID,
		own.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "own 2"}).ID,
	}
	doomedEvent := doomed.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "doomed"}).ID
	if changed, err := store.DeleteEvents(admin.In(ctx), append(slices.Clone(ownEvents), doomedEvent)); err != nil || len(changed) != 3 {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	operator := scopedOperator(t, store, admin, "operator", own.app.ID, doomed.app.ID)
	inBin := func(want ...string) {
		t.Helper()
		var got []string
		for _, filter := range []control.EventFilter{{ApplicationID: own.app.ID, Deleted: true}, {ApplicationID: doomed.app.ID, Deleted: true}} {
			got = append(got, eventIDs(listAll(t, store, ctx, filter, 10))...)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("expected the recycle bins to hold %v, got %v", want, got)
		}
	}

	if err := store.DeleteApplication(admin.In(ctx), doomed.app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	for name, change := range map[string]func(context.Context, []string) ([]string, error){
		"restore": store.RestoreEvents, "purge": store.PurgeEvents,
	} {
		changed, err := change(operator.In(ctx), []string{ownEvents[0], doomedEvent})
		if !errors.Is(err, control.ErrForbidden) || len(changed) != 0 {
			t.Fatalf("%s: expected a batch with an event of a deleted application to be refused whole, got %v (%v)", name, changed, err)
		}
		inBin(append(slices.Clone(ownEvents), doomedEvent)...)
	}
	_, err := store.PurgeEvents(operator.In(ctx), []string{ownEvents[0], "evt_vanished"})
	if !errors.Is(err, control.ErrForbidden) {
		t.Fatalf("expected a scoped actor's batch naming a missing event to be refused, got %v", err)
	}
	inBin(append(slices.Clone(ownEvents), doomedEvent)...)
	if changed, err := store.PurgeEvents(operator.In(ctx), ownEvents[:1]); err != nil || !slices.Equal(changed, ownEvents[:1]) {
		t.Fatalf("expected a batch within the entitlements to go through, got %v (%v)", changed, err)
	}
	for name, change := range map[string]func(context.Context, []string) ([]string, error){
		"delete": store.DeleteEvents, "restore": store.RestoreEvents, "purge": store.PurgeEvents,
	} {
		changed, err := change(admin.In(ctx), []string{doomedEvent, "evt_vanished", ownEvents[1], "evt_gone"})
		var invalid control.ValidationError
		if !errors.As(err, &invalid) || len(changed) != 0 {
			t.Fatalf("%s: expected an administrator's batch naming missing events to be refused whole, got %v (%v)", name, changed, err)
		}
		want := []control.FieldError{
			{Path: "/ids/1", Code: control.FieldNotFound, Message: "does not name an event"},
			{Path: "/ids/3", Code: control.FieldNotFound, Message: "does not name an event"},
		}
		if !slices.Equal(invalid.Fields, want) {
			t.Fatalf("%s: expected each missing id named, got %+v", name, invalid.Fields)
		}
		inBin(doomedEvent, ownEvents[1])
	}
	// The event of a deleted application survives it, and an actor who sees
	// every application may still change it.
	if changed, err := store.RestoreEvents(admin.In(ctx), []string{doomedEvent}); err != nil || !slices.Equal(changed, []string{doomedEvent}) {
		t.Fatalf("expected an administrator to restore the event of a deleted application, got %v (%v)", changed, err)
	}

	disabled := scopedOperator(t, store, admin, "disabled", own.app.ID)
	off := true
	if _, err := storetest.EditUser(admin.In(ctx), store, disabled.User.ID, control.UserPatch{Disabled: &off}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	for name, actor := range map[string]storetest.Actor{"disabled": disabled, "unknown": {User: control.User{ID: "usr_gone"}, SessionToken: "ses_gone"}} {
		if _, err := store.PurgeEvents(actor.In(ctx), ownEvents[1:]); !errors.Is(err, control.ErrUnauthorized) {
			t.Fatalf("expected a %s actor to be refused as signed out, got %v", name, err)
		}
	}
	inBin(ownEvents[1])
}

// TestPostgresStoreEventsOfADeletedApplicationShowNoAgent checks that an event
// kept past its application's deletion names the agent that reported it by id
// but carries no agent details, in both lists and details.
func TestPostgresStoreEventsOfADeletedApplicationShowNoAgent(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	ctx := admin.In(t.Context())
	source := newEventSource(t, store, admin)
	id := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "kept"}).ID
	if event, err := store.GetEvent(ctx, id); err != nil || event.Agent == nil {
		t.Fatalf("expected the agent before the deletion, got %#v (%v)", event.Agent, err)
	}
	if err := store.DeleteApplication(admin.In(ctx), source.app.ID); err != nil {
		t.Fatal(err)
	}
	event, err := store.GetEvent(ctx, id)
	if err != nil || event.AgentID != source.agent.ID || event.Agent != nil {
		t.Fatalf("expected the agent id without agent details, got id %q details %#v (%v)", event.AgentID, event.Agent, err)
	}
	listed := listAll(t, store, ctx, control.EventFilter{ApplicationID: source.app.ID}, 10)
	if len(listed) != 1 || listed[0].AgentID != source.agent.ID || listed[0].Agent != nil {
		t.Fatalf("expected the same in the list, got %#v", listed)
	}
}

// TestPostgresStoreEventTimeBoundsRoundUpToTheMicrosecond checks [from, to)
// over microsecond timestamps: bounds written with a sub-microsecond remainder
// are rounded up, so a bound just after an event excludes it from `from` and
// includes it in `to`.
func TestPostgresStoreEventTimeBoundsRoundUpToTheMicrosecond(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	source := newEventSource(t, store, admin)
	at := time.Date(2026, 6, 1, 12, 0, 0, 123_456_000, time.UTC)
	earlier := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "earlier", OccurredAt: control.MustEventTime(at)}).ID
	later := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "later", OccurredAt: control.MustEventTime(at.Add(time.Microsecond))}).ID
	justAfter := at.Add(500) // 12:00:00.123456500
	for _, tc := range []struct {
		name     string
		from, to time.Time
		want     []string
	}{
		{"from just after the earlier event", justAfter, time.Time{}, []string{later}},
		{"to just after the earlier event", time.Time{}, justAfter, []string{earlier}},
		{"to the later event's microsecond", time.Time{}, at.Add(time.Microsecond), []string{earlier}},
		{"from on a microsecond", at.Add(time.Microsecond), time.Time{}, []string{later}},
		{"to just after the later event", time.Time{}, at.Add(time.Microsecond + 1), []string{earlier, later}},
		{"the same instant written in another zone", at.In(time.FixedZone("JST", 9*3600)).Add(500), time.Time{}, []string{later}},
	} {
		from, err := control.EventBoundOf(tc.from, "/from", false)
		if err != nil {
			t.Fatal(err)
		}
		to, err := control.EventBoundOf(tc.to, "/to", true)
		if err != nil {
			t.Fatal(err)
		}
		filter, err := control.EventFilter{ApplicationID: source.app.ID, From: from, To: to}.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		got := eventIDs(listAll(t, store, admin.In(t.Context()), filter, 10))
		slices.Sort(got)
		want := slices.Clone(tc.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: expected %v, got %v", tc.name, want, got)
		}
		facets, err := store.EventFacets(admin.In(t.Context()), filter)
		if err != nil || facets.Total != len(want) {
			t.Fatalf("%s: expected %d counted, got %+v (%v)", tc.name, len(want), facets, err)
		}
	}
}

// TestPostgresStoreEventHookFacetsKeepTheBusiestHooks checks that facets name
// only the busiest hooks, most events first and ties by hook compared byte by
// byte, while the total still counts every event.
func TestPostgresStoreEventHookFacetsKeepTheBusiestHooks(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	source := newEventSource(t, store, admin)
	hooks := map[string]int{"Zebra": 3, "alpha": 3, "mid": 2, "ZZ-upper": 1}
	for i := 1; i <= 22; i++ {
		hooks[fmt.Sprintf("h%02d", i)] = 1
	}
	total := 0
	for hook, count := range hooks {
		for range count {
			source.ingest(t, store, control.SecurityEvent{Hook: hook, Severity: "low", Message: "counted"})
			total++
		}
	}
	// Uppercase sorts before lowercase bytewise, so ZZ-upper makes the cut
	// and h17 to h22 do not.
	want := map[string]int{"Zebra": 3, "alpha": 3, "mid": 2, "ZZ-upper": 1}
	for i := 1; i <= 16; i++ {
		want[fmt.Sprintf("h%02d", i)] = 1
	}
	facets, err := store.EventFacets(admin.In(t.Context()), control.EventFilter{ApplicationID: source.app.ID})
	if err != nil {
		t.Fatal(err)
	}
	if facets.Total != total || !maps.Equal(facets.Hooks, want) {
		t.Fatalf("expected %d events and the %d busiest hooks %v, got %d events and %v", total, control.MaxEventHookFacets, want, facets.Total, facets.Hooks)
	}
}

// TestPostgresStoreEventsAreCopiedInAndOut checks that the store shares no
// mutable state with its callers: what a caller keeps of an ingested event, a
// returned event or a returned list of changed ids can be changed without
// changing the store.
func TestPostgresStoreEventsAreCopiedInAndOut(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	ctx := admin.In(t.Context())
	source := newEventSource(t, store, admin)
	attributes := map[string]any{"action": "block", "nested": map[string]any{"depth": 1}, "list": []any{"a"}}
	ingested := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "shared?", Attributes: attributes})
	facetsOf := func() control.EventFacets {
		facets, err := store.EventFacets(ctx, control.EventFilter{ApplicationID: source.app.ID})
		if err != nil {
			t.Fatal(err)
		}
		return facets
	}
	want := facetsOf()
	if want.Actions["blocked"] != 1 {
		t.Fatalf("expected the action to count, got %+v", want)
	}
	attributes["action"] = "log"
	attributes["nested"].(map[string]any)["depth"] = 2
	attributes["list"].([]any)[0] = "b"
	ingested.Attributes["action"] = "log"
	stored := func() control.SecurityEvent {
		event, err := store.GetEvent(ctx, ingested.ID)
		if err != nil {
			t.Fatal(err)
		}
		return event
	}
	check := func(when string, event control.SecurityEvent) {
		t.Helper()
		if event.Attributes["action"] != "block" || event.Attributes["nested"].(map[string]any)["depth"] != float64(1) || event.Attributes["list"].([]any)[0] != "a" {
			t.Fatalf("%s: expected the stored attributes unchanged, got %v", when, event.Attributes)
		}
		if !sameFacets(facetsOf(), want) {
			t.Fatalf("%s: expected the facets unchanged, got %+v", when, facetsOf())
		}
	}
	check("after the caller changed what it ingested", stored())

	read := stored()
	read.Attributes["action"] = "log"
	read.Attributes["nested"].(map[string]any)["depth"] = 3
	read.Attributes["list"].([]any)[0] = "c"
	check("after the caller changed a read event", stored())
	listed := listAll(t, store, ctx, control.EventFilter{ApplicationID: source.app.ID}, 10)
	listed[0].Attributes["action"] = "log"
	check("after the caller changed a listed event", stored())

	changed, err := store.DeleteEvents(admin.In(ctx), []string{ingested.ID})
	if err != nil || len(changed) != 1 {
		t.Fatalf("delete: %v (%v)", changed, err)
	}
	deleted := stored()
	if deleted.DeletedAt == nil || deleted.DeletedBy == nil {
		t.Fatalf("expected a deleted event, got %#v", deleted)
	}
	original := *deleted.DeletedAt
	*deleted.DeletedAt = time.Time{}
	deleted.DeletedBy.Email = "forged"
	if again := stored(); again.DeletedAt == nil || !again.DeletedAt.Equal(original) || again.DeletedBy.Email == "forged" {
		t.Fatalf("expected the deletion's time and deleter unchanged, got %#v", again)
	}
	changed[0] = "evt_forged"
	recycleIDs := func() []any {
		t.Helper()
		logs := storetest.AuditLogs(t, store, control.AuditFilter{})
		for _, entry := range logs {
			if entry.Action == "event.recycle.delete" {
				if ids, ok := entry.Details["ids"].([]any); ok && len(ids) == 1 && ids[0] == ingested.ID {
					return ids
				}
			}
		}
		t.Fatalf("expected an audit entry recording the recycle of %s, got %+v", ingested.ID, logs)
		return nil
	}
	recycleIDs()[0] = "evt_forged"
	recycleIDs()

	when := time.Now()
	forged := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "server-owned",
		DeletedAt: &when, PurgedAt: &when, DeletedBy: &control.RecordedActor{Kind: control.ActorUser, ID: admin.User.ID, Email: "forged"}, Agent: &control.EventAgent{ID: "agt_forged"}})
	kept, err := store.GetEvent(ctx, forged.ID)
	if err != nil || kept.DeletedAt != nil || kept.DeletedBy != nil || kept.Agent != nil && kept.Agent.ID == "agt_forged" {
		t.Fatalf("expected a report to set none of the server's members, got %#v (%v)", kept, err)
	}
}

// TestPostgresStoreEventsKeepTheSeverityTheAgentReported checks that the
// severity an agent reported is kept as it came, apart from the attributes it
// may also send and from the severity it reads as, which is read once at ingest
// (white space trimmed as Go trims it) and is what lists and counts use. A
// caller cannot set the reported severity itself.
func TestPostgresStoreEventsKeepTheSeverityTheAgentReported(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	source := newEventSource(t, store, admin)
	forged := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "\tFATAL\u00a0", ReportedSeverity: "low", Message: "reported", Attributes: map[string]any{"reported_severity": "low"}})
	plain := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "Warning", Message: "single"})
	for id, want := range map[string][2]string{forged.ID: {"\tFATAL\u00a0", "critical"}, plain.ID: {"Warning", "medium"}} {
		event, err := store.GetEvent(admin.In(t.Context()), id)
		if err != nil || event.ReportedSeverity != want[0] || event.Severity != want[1] {
			t.Fatalf("expected the reported severity %q read as %q, got %q read as %q (%v)", want[0], want[1], event.ReportedSeverity, event.Severity, err)
		}
	}
	event, _ := store.GetEvent(admin.In(t.Context()), forged.ID)
	if event.Attributes["reported_severity"] != "low" {
		t.Fatalf("expected the attributes kept as sent, got %v", event.Attributes)
	}
	facets, err := store.EventFacets(admin.In(t.Context()), control.EventFilter{ApplicationID: source.app.ID})
	if err != nil || facets.Severities["critical"] != 1 || facets.Severities["medium"] != 1 {
		t.Fatalf("expected fatal to count as critical and Warning as medium, got %+v (%v)", facets, err)
	}
}

// TestPostgresStoreEventDeletersAreRecordedAsTheyWere checks that an event in
// the recycle bin names the user who put it there by the id, email and name
// recorded then, which a later change to the user does not alter.
func TestPostgresStoreEventDeletersAreRecordedAsTheyWere(t *testing.T) {
	store, _ := openIsolatedStore(t, time.Now)
	admin := storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
	ctx := admin.In(t.Context())
	source := newEventSource(t, store, admin)
	event := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "recorded"})
	operator := scopedOperator(t, store, admin, "recorder", source.app.ID)
	if changed, err := store.DeleteEvents(operator.In(ctx), []string{event.ID}); err != nil || len(changed) != 1 {
		t.Fatalf("recycle: %v (%v)", changed, err)
	}
	renamed := "Renamed"
	if _, err := storetest.EditUser(admin.In(ctx), store, operator.User.ID, control.UserPatch{Name: &renamed}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	got, err := store.GetEvent(ctx, event.ID)
	if err != nil || got.DeletedBy == nil || *got.DeletedBy != control.UserActor(operator.User.ID, operator.User.Email, operator.User.Name) {
		t.Fatalf("expected the deleter recorded as %s %s <%s>, got %#v (%v)", operator.User.ID, operator.User.Name, operator.User.Email, got.DeletedBy, err)
	}
}

// TestPostgresStoreEventsKeepTheTimesStoresCanHold checks that the store keeps
// a reported event time as the event time it is: in UTC to the microsecond.
func TestPostgresStoreEventsKeepTheTimesStoresCanHold(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	source := newEventSource(t, store, admin)
	at := time.Date(2026, 6, 1, 9, 0, 0, 123_456_789, time.FixedZone("", 9*3600))
	reported, err := control.ReportedEventTime(&at)
	if err != nil {
		t.Fatal(err)
	}
	event := source.ingest(t, store, control.SecurityEvent{Hook: "sql", Severity: "low", Message: "timed", OccurredAt: reported})
	got, err := store.GetEvent(admin.In(t.Context()), event.ID)
	if want := at.UTC().Truncate(time.Microsecond); err != nil || !got.OccurredAt.Time().Equal(want) || got.OccurredAt.Time().Location() != time.UTC {
		t.Fatalf("expected the time kept as %s, got %s (%v)", want.Format(time.RFC3339Nano), got.OccurredAt, err)
	}
}

// TestPostgresStoreEventFiltersSelectByOwnerAndDimension checks each owner and
// dimension filter on a fixture of two applications, two environments with an
// agent each, and policies and algorithms that cross them, so every filter is
// the only thing separating the events it lists from the ones it leaves out.
// The expected events are written out by hand; the counts follow from them.
func TestPostgresStoreEventFiltersSelectByOwnerAndDimension(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	ctx := admin.In(t.Context())
	first, other := newEventSource(t, store, admin), newEventSource(t, store, admin)
	staging, err := store.CreateEnvironment(admin.In(ctx), first.app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	stagingAgent, err := store.RegisterAgent(storetest.AsAgentOf(t, store, first.app), control.Agent{EnvironmentID: staging.ID, Hostname: "events-2", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	second := eventSource{app: first.app, env: staging, agent: stagingAgent}
	shared, own := control.NewID("pol"), control.NewID("pol")
	fixtures := []struct {
		source eventSource
		event  control.SecurityEvent
	}{
		{first, control.SecurityEvent{PolicyID: shared, Algorithm: "sql_regex", Hook: "sql", Severity: "critical", Message: "production shared regex"}},
		{first, control.SecurityEvent{PolicyID: own, Algorithm: "sql_regex", Hook: "sql", Severity: "high", Message: "production own regex"}},
		{second, control.SecurityEvent{PolicyID: shared, Algorithm: "sql_tautology", Hook: "sql", Severity: "medium", Message: "staging shared tautology"}},
		{second, control.SecurityEvent{Hook: "command", Severity: "low", Message: "staging unattributed"}},
		{other, control.SecurityEvent{PolicyID: shared, Algorithm: "sql_regex", Hook: "sql", Severity: "info", Message: "other shared regex"}},
	}
	for _, fixture := range fixtures {
		fixture.source.ingest(t, store, fixture.event)
	}
	for _, tc := range []struct {
		name   string
		filter control.EventFilter
		want   []int
	}{
		{"one application", control.EventFilter{ApplicationID: first.app.ID}, []int{0, 1, 2, 3}},
		{"the other application", control.EventFilter{ApplicationID: other.app.ID}, []int{4}},
		{"one environment", control.EventFilter{ApplicationID: first.app.ID, EnvironmentID: staging.ID}, []int{2, 3}},
		{"one agent", control.EventFilter{ApplicationID: first.app.ID, AgentID: first.agent.ID}, []int{0, 1}},
		{"one policy", control.EventFilter{ApplicationID: first.app.ID, PolicyID: shared}, []int{0, 2}},
		{"one algorithm", control.EventFilter{ApplicationID: first.app.ID, Algorithm: "sql_regex"}, []int{0, 1}},
		{"a policy across applications", control.EventFilter{PolicyID: shared, Algorithm: "sql_regex"}, []int{0, 4}},
		{"an environment of another application", control.EventFilter{ApplicationID: first.app.ID, EnvironmentID: other.env.ID}, nil},
		{"an agent of another environment", control.EventFilter{EnvironmentID: staging.ID, AgentID: first.agent.ID}, nil},
		{"an algorithm compared exactly", control.EventFilter{ApplicationID: first.app.ID, Algorithm: "SQL_REGEX"}, nil},
	} {
		want := control.EventFacets{Types: map[string]int{}, Severities: map[string]int{}, Actions: map[string]int{}, Hooks: map[string]int{}}
		var messages []string
		for _, i := range tc.want {
			event := fixtures[i].event
			messages = append(messages, event.Message)
			want.Total++
			want.Types["hook"]++
			want.Severities[event.Severity]++
			want.Actions["unknown"]++
			want.Hooks[event.Hook]++
		}
		slices.Sort(messages)
		var listed []string
		for _, event := range listAll(t, store, ctx, tc.filter, control.MaxEventPageSize) {
			listed = append(listed, event.Message)
		}
		slices.Sort(listed)
		if !slices.Equal(listed, messages) {
			t.Fatalf("%s: expected the list %v, got %v", tc.name, messages, listed)
		}
		facets, err := store.EventFacets(ctx, tc.filter)
		if err != nil {
			t.Fatalf("%s: facets: %v", tc.name, err)
		}
		if !sameFacets(facets, want) {
			t.Fatalf("%s: facets\n got: %+v\nwant: %+v", tc.name, facets, want)
		}
	}
}
