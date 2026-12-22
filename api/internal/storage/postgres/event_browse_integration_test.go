package postgres

import (
	"context"
	"database/sql"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type eventFixture struct {
	app   control.Application
	env   control.Environment
	agent control.Agent
}

func newEventFixture(t *testing.T, store *Store, actor storetest.Actor) eventFixture {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(actor.In(ctx), control.Application{Name: "Events " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env, err := store.CreateEnvironment(actor.In(ctx), app.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "events-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	return eventFixture{app: app, env: env, agent: agent}
}

// event is a hook event: attack alert rules other tests leave in the shared
// database would queue a delivery for every attack.
func (f eventFixture) event(message string) control.SecurityEvent {
	return control.SecurityEvent{
		Type: "hook", ApplicationID: f.app.ID, EnvironmentID: f.env.ID, AgentID: f.agent.ID,
		Hook: "sql", Severity: "low", Message: message, Attributes: map[string]any{"request.uri": "/search?q=1"},
	}
}

// asAgent is the context of a request of the fixture's agent.
func (f eventFixture) asAgent(t *testing.T, store *Store) context.Context {
	return storetest.AsAgentOf(t, store, f.app)
}

func (f eventFixture) ingest(t *testing.T, store *Store, message string) string {
	t.Helper()
	event, err := store.IngestEvent(f.asAgent(t, store), f.event(message))
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	return event.ID
}

func explain(t *testing.T, db *sql.DB, query string, args []any) string {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	// The test tables are small enough that a sequential scan would win on
	// cost; turning scans off asks whether an index can serve the order.
	if _, err := tx.ExecContext(t.Context(), `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(t.Context(), "EXPLAIN "+query, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	return strings.Join(plan, "\n")
}

// The live list, the recycle bin and one peer's events each read a partial
// index in the list's order, comparing ids bytewise, so a page is cut from the index without
// sorting the application's events.
func TestPostgresEventBrowseIndexesServeTheListOrder(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	fixture := newEventFixture(t, store, admin)
	fixture.ingest(t, store, "indexed")
	for name, want := range map[string]string{
		"idx_event_ingest_outbox_browse":      `(application_id, occurred_at DESC, id COLLATE "C" DESC) WHERE (deleted_at IS NULL)`,
		"idx_event_ingest_outbox_recycle_bin": `(application_id, occurred_at DESC, id COLLATE "C" DESC) WHERE ((deleted_at IS NOT NULL) AND (purged_at IS NULL))`,
		"idx_event_ingest_outbox_remote_addr": `(remote_addr, occurred_at DESC, id COLLATE "C" DESC) WHERE ((remote_addr IS NOT NULL) AND (purged_at IS NULL))`,
	} {
		var definition string
		if err := store.db.QueryRowContext(t.Context(), `SELECT indexdef FROM pg_indexes WHERE indexname = $1`, name).Scan(&definition); err != nil {
			t.Fatalf("index %s: %v", name, err)
		}
		if !strings.HasSuffix(definition, want) {
			t.Fatalf("expected %s to end with %s, got %s", name, want, definition)
		}
	}
	cursor := &control.EventCursor{OccurredAt: control.MustEventTime(time.Now().UTC().Truncate(time.Microsecond)), ID: "evt_cursor"}
	for index, filter := range map[string]control.EventFilter{
		"idx_event_ingest_outbox_browse":      {ApplicationID: fixture.app.ID},
		"idx_event_ingest_outbox_recycle_bin": {ApplicationID: fixture.app.ID, Deleted: true},
		"idx_event_ingest_outbox_remote_addr": {RemoteAddr: "203.0.113.7"},
	} {
		query, args := eventListSQL(tenancy.All(), filter, cursor, control.DefaultEventPageSize+1)
		plan := explain(t, store.db, query, args)
		if !regexp.MustCompile(`Limit .*\n\s*->  Index Scan using ` + index + ` on event_ingest_outbox`).MatchString(plan) {
			t.Fatalf("expected the page cut from %s in order, before any sort or join, got:\n%s", index, plan)
		}
	}
}

// A container behind a proxy can report any text a client sent as the peer.
// None is too long for the index, and a purge leaves none behind.
func TestPostgresEventRemoteAddrNeitherFailsAnInsertNorOutlivesAPurge(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	fixture := newEventFixture(t, store, admin)
	var text strings.Builder
	for text.Len() < 16<<10 {
		text.WriteString(control.NewID("x"))
	}
	event := fixture.event("long")
	event.Attributes = map[string]any{"request.remote_addr": text.String()}
	stored, err := store.IngestEvent(fixture.asAgent(t, store), event)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	remaining := `SELECT count(*) FROM event_ingest_outbox WHERE id = $1 AND remote_addr IS NOT NULL`
	if n := countRows(t, store, remaining, stored.ID); n != 1 {
		t.Fatalf("expected the reported text kept, got %d rows", n)
	}
	ctx := admin.In(t.Context())
	if _, err := store.DeleteEvents(ctx, []string{stored.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PurgeEvents(ctx, []string{stored.ID}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, store, remaining, stored.ID); n != 0 {
		t.Fatal("a purged event kept its peer")
	}
}

// Events of one microsecond are ordered by their ids' bytes, the order Go
// compares them in, whatever the database's collation.
func TestPostgresEventTiesCompareIdsBytewise(t *testing.T) {
	store, admin := openIsolatedStore(t, time.Now)
	fixture := newEventFixture(t, store, admin)
	at := time.Date(2026, 6, 1, 12, 0, 0, 123_456_000, time.UTC)
	suffix := strings.TrimPrefix(fixture.app.ID, "app_")
	upper, lower := "evt_tie_"+suffix+"_B", "evt_tie_"+suffix+"_a"
	for _, id := range []string{upper, lower} {
		if _, err := store.db.ExecContext(t.Context(), `
			INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, policy_version, hook, algorithm, severity, message, attributes, occurred_at, ingested_at)
			VALUES ($1, 'attack', $2, $3, $4, 0, 'sql', '', 'high', 'tie', '{}'::jsonb, $5, $5)
		`, id, fixture.app.ID, fixture.env.ID, fixture.agent.ID, at); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	filter := control.EventFilter{ApplicationID: fixture.app.ID}
	first, err := store.ListEvents(admin.In(t.Context()), filter, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || first.Items[0].ID != lower || first.Next == nil {
		t.Fatalf("expected %s first (a sorts after B bytewise), got %#v", lower, first)
	}
	second, err := store.ListEvents(admin.In(t.Context()), filter, first.Next, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 1 || second.Items[0].ID != upper || !second.Items[0].OccurredAt.Equal(control.MustEventTime(at)) {
		t.Fatalf("expected %s at %s on the second page, got %#v", upper, at.Format(time.RFC3339Nano), second.Items)
	}
}

// openIsolatedStore seeds a fresh schema that is dropped when the test ends.
// Event tests write many rows; in the shared database they would crowd out
// the rows that tests on a fixed clock look for among the newest.
func openIsolatedStore(t *testing.T, now func() time.Time) (*Store, storetest.Actor) {
	t.Helper()
	return seedIsolatedStore(t, openScratchDB(t), now)
}

func seedIsolatedStore(t *testing.T, db *sql.DB, now func() time.Time) (*Store, storetest.Actor) {
	t.Helper()
	store := must(NewStore(db, now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin"))
	if err := store.EnsureSeedData(t.Context()); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return store, storetest.SignIn(t, store, "admin@ohmyrasp.local", integrationAdminPassword)
}
