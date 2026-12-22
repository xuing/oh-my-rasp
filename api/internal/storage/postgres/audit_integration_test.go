package postgres

import (
	"errors"
	"iter"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func deleteUserRow(store *Store) func(*testing.T, string) {
	return func(t *testing.T, userID string) {
		t.Helper()
		if _, err := store.db.ExecContext(t.Context(), `DELETE FROM users WHERE id = $1`, userID); err != nil {
			t.Fatalf("delete user: %v", err)
		}
	}
}

// An export decides whether it is truncated from a count and then reads its
// rows, and both must be of the same log: an entry recorded while the export
// is being read is in neither.
func TestPostgresStoreAuditExportCountsAndReadsOneSnapshot(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	record := func(resource string) {
		t.Helper()
		if err := store.RecordAuditLog(admin.In(ctx), "snapshot.test", resource, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	for _, resource := range []string{"one", "two", "three"} {
		record(resource)
	}
	export, err := store.ExportAuditLogs(ctx, control.AuditFilter{Action: "snapshot.test"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer export.Close()
	next, stop := iter.Pull2(export.Entries())
	defer stop()
	entry, err, _ := next()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{entry.Resource}
	record("four")
	for {
		entry, err, more := next()
		if !more {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, entry.Resource)
	}
	if want := []string{"three", "two", "one"}; !slices.Equal(got, want) || export.Truncated() {
		t.Fatalf("expected the rows of the log the count saw, untruncated, got %v (truncated %v)", got, export.Truncated())
	}
}

// auditSource records entries under names no other test uses, so that a
// store shared between tests lists only these.
type auditSource struct {
	store    control.Store
	action   string
	resource string
}

func newAuditSource(store control.Store) auditSource {
	suffix := control.NewID("t")
	return auditSource{store: store, action: "test.entry." + suffix, resource: "test-" + suffix + "-"}
}

func (a auditSource) filter() control.AuditFilter {
	return control.AuditFilter{Action: a.action}
}

// record writes an entry for the source's action as actor and returns it as
// listed.
func (a auditSource) record(t *testing.T, actor storetest.Actor, resource string) control.AuditLog {
	t.Helper()
	if err := a.store.RecordAuditLog(actor.In(t.Context()), control.AuditAction(a.action), a.resource+resource, map[string]any{"note": resource}); err != nil {
		t.Fatalf("record %s: %v", resource, err)
	}
	page, err := a.store.ListAuditLogs(t.Context(), control.AuditFilter{Action: a.action, Resource: a.resource + resource}, nil, 1)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("read back %s: %v (%v)", resource, page.Items, err)
	}
	return page.Items[0]
}

func at(t time.Time) *time.Time { return &t }

func resources(entries []control.AuditLog) []string {
	out := make([]string, len(entries))
	for i, entry := range entries {
		out[i] = entry.Resource
	}
	return out
}

// signedInViewer creates a viewer and signs them in.
func signedInViewer(t *testing.T, store control.Store, admin storetest.Actor, name string) storetest.Actor {
	t.Helper()
	email := control.NewID("audit") + "@example.test"
	_, err := store.CreateUser(admin.In(t.Context()), control.NewUser{
		Name: name, Email: email, Password: "audit-password-1",
		Roles: []control.Role{control.RoleViewer}, Access: allApplications,
	})
	if err != nil {
		t.Fatalf("create user %s: %v", name, err)
	}
	return storetest.SignIn(t, store, email, "audit-password-1")
}

// TestPostgresStoreAuditListFilters checks that each filter narrows the list
// and that they combine: the actor by id, the action by its exact name, the
// resource by its start, and the time window as [from, to), newest first.
func TestPostgresStoreAuditListFilters(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	source := newAuditSource(store)
	ada, grace := signedInViewer(t, store, admin, "Ada"), signedInViewer(t, store, admin, "Grace")
	pause := func() { time.Sleep(3 * time.Millisecond) }
	first := source.record(t, ada, "alpha-1")
	pause()
	second := source.record(t, grace, "alpha-2")
	pause()
	third := source.record(t, ada, "beta-3")
	pause()
	other := control.NewID("other")
	if err := store.RecordAuditLog(ada.In(ctx), control.AuditAction(other), source.resource+"alpha-4", nil); err != nil {
		t.Fatal(err)
	}

	list := func(filter control.AuditFilter) []string {
		t.Helper()
		page, err := store.ListAuditLogs(ctx, filter, nil, control.MaxAuditPageSize)
		if err != nil {
			t.Fatalf("list %+v: %v", filter, err)
		}
		return resources(page.Items)
	}
	// The resource prefix names the source's four entries, whatever their action.
	everything := control.AuditFilter{Resource: source.resource}
	if got, want := list(everything), []string{source.resource + "alpha-4", third.Resource, second.Resource, first.Resource}; !slices.Equal(got, want) {
		t.Fatalf("expected the source's entries newest first, got %v want %v", got, want)
	}
	for name, tc := range map[string]struct {
		filter control.AuditFilter
		want   []string
	}{
		"actor":             {control.AuditFilter{Resource: source.resource, ActorID: ada.User.ID}, []string{source.resource + "alpha-4", third.Resource, first.Resource}},
		"action is exact":   {control.AuditFilter{Action: source.action}, []string{third.Resource, second.Resource, first.Resource}},
		"action prefix":     {control.AuditFilter{Action: "test.entry", Resource: source.resource}, nil},
		"resource prefix":   {control.AuditFilter{Action: source.action, Resource: source.resource + "alpha"}, []string{second.Resource, first.Resource}},
		"resource beyond":   {control.AuditFilter{Resource: source.resource + "alpha-11"}, nil},
		"actor and action":  {control.AuditFilter{ActorID: grace.User.ID, Action: source.action}, []string{second.Resource}},
		"from is inclusive": {control.AuditFilter{Action: source.action, From: at(second.CreatedAt)}, []string{third.Resource, second.Resource}},
		"to is exclusive":   {control.AuditFilter{Action: source.action, To: at(third.CreatedAt)}, []string{second.Resource, first.Resource}},
		"a window":          {control.AuditFilter{Action: source.action, From: at(second.CreatedAt), To: at(third.CreatedAt)}, []string{second.Resource}},
		"an empty window":   {control.AuditFilter{Action: source.action, From: at(second.CreatedAt), To: at(second.CreatedAt)}, nil},
		"an unknown actor":  {control.AuditFilter{Resource: source.resource, ActorID: "usr_nobody"}, nil},
		// A bound that is present is a bound, whatever time it names: the first
		// instant of year 1 is Go's zero time, which must not read as absent.
		"to the first instant":   {control.AuditFilter{Action: source.action, To: at(time.Time{})}, nil},
		"from the first instant": {control.AuditFilter{Action: source.action, From: at(time.Time{})}, []string{third.Resource, second.Resource, first.Resource}},
		"to the epoch":           {control.AuditFilter{Action: source.action, To: at(time.Unix(0, 0))}, nil},
		"a window not found":     {control.AuditFilter{Action: source.action, From: at(third.CreatedAt.Add(time.Hour))}, nil},
	} {
		if tc.want == nil {
			tc.want = []string{}
		}
		if got := list(tc.filter); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
	// A page ends where its limit says and names where the next begins.
	page, err := store.ListAuditLogs(ctx, source.filter(), nil, 2)
	if err != nil || len(page.Items) != 2 || page.Next == nil || *page.Next != control.CursorOf(second) {
		t.Fatalf("expected a page of two ending at %v, got %v next %v (%v)", second.Resource, resources(page.Items), page.Next, err)
	}
	if page, err = store.ListAuditLogs(ctx, source.filter(), nil, 3); err != nil || len(page.Items) != 3 || page.Next != nil {
		t.Fatalf("expected the last page to name no next, got %d next %v (%v)", len(page.Items), page.Next, err)
	}
}

// TestPostgresStoreAuditPagesAreStableUnderInserts checks that a cursor
// continues the list it came from: entries recorded between two pages are not
// in the later pages, and no entry that was there is repeated or skipped.
func TestPostgresStoreAuditPagesAreStableUnderInserts(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	source := newAuditSource(store)
	var recorded []control.AuditLog
	for _, name := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		recorded = append(recorded, source.record(t, admin, name))
		time.Sleep(2 * time.Millisecond)
	}
	filter := source.filter()
	first, err := store.ListAuditLogs(ctx, filter, nil, 3)
	if err != nil || len(first.Items) != 3 || first.Next == nil {
		t.Fatalf("first page: %v (%v)", resources(first.Items), err)
	}
	newer := []control.AuditLog{source.record(t, admin, "8"), source.record(t, admin, "9")}
	var seen []control.AuditLog
	seen = append(seen, first.Items...)
	for cursor, pages := first.Next, 0; cursor != nil; pages++ {
		if pages > 5 {
			t.Fatalf("the list does not end: %v after %d pages", resources(seen), pages)
		}
		page, err := store.ListAuditLogs(ctx, filter, cursor, 3)
		if err != nil {
			t.Fatalf("continue after %v: %v", cursor, err)
		}
		seen = append(seen, page.Items...)
		cursor = page.Next
	}
	want := resources(reversed(recorded))
	if got := resources(seen); !slices.Equal(got, want) {
		t.Fatalf("expected the seven entries recorded before the first page, newest first, got %v want %v", got, want)
	}
	for _, entry := range newer {
		if slices.ContainsFunc(seen, func(e control.AuditLog) bool { return e.ID == entry.ID }) {
			t.Fatalf("entry %s, recorded after the first page, appeared in a later one", entry.Resource)
		}
	}
	if all, err := store.ListAuditLogs(ctx, filter, nil, control.MaxAuditPageSize); err != nil || len(all.Items) != 9 {
		t.Fatalf("expected a new list to hold all nine entries, got %d (%v)", len(all.Items), err)
	}
}

// TestPostgresStoreAuditPagesBreakTiesById checks that entries recorded at one
// instant are listed by id, highest byte-wise first, and paged without repeats
// or gaps through cursors as a client holds them, encoded and decoded. The
// store must run on a clock that never moves and reads an instant with a
// remainder below a microsecond, which the store keeps no finer than.
func TestPostgresStoreAuditPagesBreakTiesById(t *testing.T) {
	// A remainder below a microsecond is what the store drops on writing.
	instant := time.Date(2026, 12, 19, 12, 0, 0, 123_456_789, time.UTC)
	store, admin := openScratchStoreWith(t, func() time.Time { return instant }, integrationAdminPassword)
	ctx := t.Context()
	source := newAuditSource(store)
	var recorded []control.AuditLog
	for _, name := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		recorded = append(recorded, source.record(t, admin, name))
	}
	for _, entry := range recorded {
		if !entry.CreatedAt.Equal(recorded[0].CreatedAt) || entry.CreatedAt.Nanosecond()%1000 != 0 {
			t.Fatalf("expected one instant on a whole microsecond, got %v and %v", recorded[0].CreatedAt, entry.CreatedAt)
		}
	}
	// The order, written out without the code under test: ids by their bytes,
	// the highest first.
	want := make([]string, len(recorded))
	for i, entry := range recorded {
		want[i] = entry.ID
	}
	slices.Sort(want)
	slices.Reverse(want)
	filter, err := source.filter().Normalize()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var cursor *control.AuditCursor
	for pages := 0; ; pages++ {
		if pages > 7 {
			t.Fatalf("the list does not end: %v after %d pages", got, pages)
		}
		page, err := store.ListAuditLogs(ctx, filter, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range page.Items {
			got = append(got, entry.ID)
		}
		if page.Next == nil {
			break
		}
		token := page.Next.Encode(filter)
		decoded, err := control.DecodeAuditCursor(token, filter)
		if err != nil {
			t.Fatalf("a cursor the list issued did not decode: %v", err)
		}
		cursor = &decoded
	}
	if !slices.Equal(got, want) {
		t.Fatalf("expected the entries by descending id\n got: %v\nwant: %v", got, want)
	}
}

// TestPostgresStoreAuditExportHoldsTheNewestUpToItsLimit checks that an export
// holds the newest entries the filter selects up to its limit and says whether
// it left any out, and that it is a snapshot: entries recorded after it opened
// are not in it.
func TestPostgresStoreAuditExportHoldsTheNewestUpToItsLimit(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	source := newAuditSource(store)
	var recorded []control.AuditLog
	for _, name := range []string{"1", "2", "3", "4", "5"} {
		recorded = append(recorded, source.record(t, admin, name))
		time.Sleep(2 * time.Millisecond)
	}
	read := func(limit int) ([]control.AuditLog, bool) {
		t.Helper()
		export, err := store.ExportAuditLogs(ctx, source.filter(), limit)
		if err != nil {
			t.Fatalf("export %d: %v", limit, err)
		}
		defer export.Close()
		var entries []control.AuditLog
		for entry, err := range export.Entries() {
			if err != nil {
				t.Fatalf("read the export: %v", err)
			}
			entries = append(entries, entry)
		}
		return entries, export.Truncated()
	}
	newest := resources(reversed(recorded))
	for limit, tc := range map[int]struct {
		want      []string
		truncated bool
	}{
		3:  {newest[:3], true},
		4:  {newest[:4], true},
		5:  {newest, false},
		6:  {newest, false},
		50: {newest, false},
	} {
		entries, truncated := read(limit)
		if !slices.Equal(resources(entries), tc.want) || truncated != tc.truncated {
			t.Errorf("limit %d: got %v truncated %v, want %v truncated %v", limit, resources(entries), truncated, tc.want, tc.truncated)
		}
	}
	export, err := store.ExportAuditLogs(ctx, source.filter(), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer export.Close()
	source.record(t, admin, "6")
	var count int
	for _, err := range export.Entries() {
		if err != nil {
			t.Fatal(err)
		}
		count++
	}
	if count != 5 || export.Truncated() {
		t.Fatalf("expected the export opened before the sixth entry to hold five, got %d truncated %v", count, export.Truncated())
	}
}

// TestPostgresStoreAuditEntriesResolveById checks that an entry is read by its
// id exactly as the list shows it, and that an id no entry has is not found.
func TestPostgresStoreAuditEntriesResolveById(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	source := newAuditSource(store)
	entry := source.record(t, admin, "one")
	got, err := store.GetAuditLog(ctx, entry.ID)
	if err != nil || got.ID != entry.ID || got.Action != entry.Action || got.Resource != entry.Resource || got.Actor != entry.Actor ||
		!got.CreatedAt.Equal(entry.CreatedAt) || got.Details["note"] != "one" {
		t.Fatalf("expected %+v, got %+v (%v)", entry, got, err)
	}
	for _, id := range []string{"aud_missing", "", entry.Resource} {
		if _, err := store.GetAuditLog(ctx, id); err == nil || !isNotFound(err) {
			t.Errorf("expected %q to be not found, got %v", id, err)
		}
	}
}

// TestPostgresStoreAuditActorsAreRecordedAsTheyWere checks that an entry names
// its actor by the id, email and name recorded when the actor acted, which
// neither a rename nor the user's deletion changes, and that the entry stays
// listed under the actor's id. deleteUser removes the user from the store.
func TestPostgresStoreAuditActorsAreRecordedAsTheyWere(t *testing.T) {
	store, admin := openScratchStore(t)
	deleteUser := deleteUserRow(store)
	ctx := t.Context()
	source := newAuditSource(store)
	ada := signedInViewer(t, store, admin, "Ada")
	entry := source.record(t, ada, "by-ada")
	want := control.RecordedActor{Kind: control.ActorUser, ID: ada.User.ID, Email: ada.User.Email, Name: "Ada"}
	if entry.Actor != want {
		t.Fatalf("expected %+v, got %+v", want, entry.Actor)
	}
	if _, err := storetest.EditUser(admin.In(ctx), store, ada.User.ID, control.UserPatch{Name: new("Grace")}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	later := source.record(t, ada, "by-grace")
	if later.Actor.Name != "Grace" {
		t.Fatalf("expected a later entry to name the user as they are then, got %+v", later.Actor)
	}
	deleteUser(t, ada.User.ID)
	for _, id := range []string{entry.ID, later.ID} {
		got, err := store.GetAuditLog(ctx, id)
		if err != nil || got.Actor.ID != ada.User.ID || got.Actor.Email != ada.User.Email || got.Actor.Kind != control.ActorUser {
			t.Fatalf("expected %s to keep its actor after the user's deletion, got %+v (%v)", id, got.Actor, err)
		}
	}
	if got, _ := store.GetAuditLog(ctx, entry.ID); got.Actor.Name != "Ada" {
		t.Fatalf("expected the entry to keep the name it was written with, got %q", got.Actor.Name)
	}
	page, err := store.ListAuditLogs(ctx, control.AuditFilter{ActorID: ada.User.ID, Action: source.action}, nil, 10)
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("expected both entries listed under the deleted user's id, got %v (%v)", resources(page.Items), err)
	}
	// An entry names the caller, so a request without a session records none.
	if err := store.RecordAuditLog(ctx, control.AuditAction(source.action), source.resource+"by-nobody", nil); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("expected a request without a session to be refused, got %v", err)
	}
}

// TestPostgresStoreAuditEntriesCarryNothingTheCallerCanChange checks that
// details are stored as written and that changing a returned entry does not
// change the log.
func TestPostgresStoreAuditEntriesCarryNothingTheCallerCanChange(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	source := newAuditSource(store)
	details := map[string]any{"ids": []string{"a", "b"}, "count": 2, "nested": map[string]any{"ok": true}}
	if err := store.RecordAuditLog(admin.In(ctx), control.AuditAction(source.action), source.resource+"details", details); err != nil {
		t.Fatal(err)
	}
	details["count"] = 99
	read := func() control.AuditLog {
		page, err := store.ListAuditLogs(ctx, source.filter(), nil, 1)
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("read: %v (%v)", page.Items, err)
		}
		return page.Items[0]
	}
	entry := read()
	if entry.Details["count"] != float64(2) || len(entry.Details["ids"].([]any)) != 2 || entry.Details["nested"].(map[string]any)["ok"] != true {
		t.Fatalf("expected the details as recorded, in the types JSON gives them, got %#v", entry.Details)
	}
	entry.Details["count"] = 7
	entry.Details["nested"].(map[string]any)["ok"] = false
	if again := read(); again.Details["count"] != float64(2) || again.Details["nested"].(map[string]any)["ok"] != true {
		t.Fatalf("expected a returned entry to be a copy, got %#v", again.Details)
	}
}

// TestPostgresStoreAuditRecordsSignInsAndNotAgents checks that a person's
// sign-in is audited under their account and that an agent's registration,
// which is how it authenticates, and what it ingests, are not.
func TestPostgresStoreAuditRecordsSignInsAndNotAgents(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	password := "sign-in-password"
	user, err := store.CreateUser(admin.In(ctx), control.NewUser{Name: "Signer", Email: control.NewID("signer") + "@example.test", Password: password, Roles: []control.Role{control.RoleViewer}, Access: allApplications})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Login(ctx, user.Email, password); err != nil {
		t.Fatalf("sign in: %v", err)
	}
	page, err := store.ListAuditLogs(ctx, control.AuditFilter{ActorID: user.ID, Action: "auth.login"}, nil, 10)
	if err != nil || len(page.Items) != 1 || page.Items[0].Actor.Email != user.Email || page.Items[0].Actor.Kind != control.ActorUser {
		t.Fatalf("expected one sign-in entry naming the user, got %+v (%v)", page.Items, err)
	}

	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Agents " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	// Whatever an agent does must add nothing to the log, under any action and
	// any resource: compare the whole log before and after.
	page, err = store.ListAuditLogs(ctx, control.AuditFilter{}, nil, 1)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected the log to hold what setting up wrote, got %v (%v)", page.Items, err)
	}
	newest := page.Items[0]
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "agent-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, env.ID, agent.ID); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	reporting := storetest.AsAgentOf(t, store, app)
	if _, err := store.HeartbeatAgent(reporting, agent.ID, "online"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if _, err := store.IngestDependency(reporting, control.Dependency{ApplicationID: app.ID, AgentID: agent.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
		t.Fatalf("ingest dependency: %v", err)
	}
	if _, err := store.IngestBaselineFinding(reporting, control.BaselineFinding{ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, CheckID: "c1", Title: "t", Severity: "low", Status: "failed"}); err != nil {
		t.Fatalf("ingest finding: %v", err)
	}
	var added []string
	for cursor := (*control.AuditCursor)(nil); ; {
		page, err := store.ListAuditLogs(ctx, control.AuditFilter{}, cursor, control.MaxAuditPageSize)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range page.Items {
			if entry.ID == newest.ID {
				page.Next = nil
				break
			}
			added = append(added, entry.Action+" "+entry.Resource)
		}
		if page.Next == nil {
			break
		}
		cursor = page.Next
	}
	if len(added) != 0 {
		t.Fatalf("expected agents to leave the log as it was, got new entries %v", added)
	}
}

func reversed(entries []control.AuditLog) []control.AuditLog {
	out := slices.Clone(entries)
	slices.Reverse(out)
	return out
}

func isNotFound(err error) bool { return errors.Is(err, control.ErrNotFound) }
