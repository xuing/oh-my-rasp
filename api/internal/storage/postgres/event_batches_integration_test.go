package postgres

import (
	"slices"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// Restore and purge of the same events race. Whichever runs first takes the
// whole batch and the other finds nothing left for it, as in either serial
// order.
func TestPostgresRestoreAndPurgeHaveOneCompleteWinner(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	restorer, purger := r.named(t, "restorer", false), r.named(t, "purger", false)
	for round := range 4 {
		ids := r.recycled(t, 6)
		reversed := slices.Clone(ids)
		slices.Reverse(reversed)
		var restored, purged []string
		restore := inBackground(func() (err error) { restored, err = restorer.RestoreEvents(r.admin.In(ctx), ids); return })
		purge := inBackground(func() (err error) { purged, err = purger.PurgeEvents(r.admin.In(ctx), reversed); return })
		if err := restore.wait(t); err != nil {
			t.Fatalf("round %d: restore: %v", round, err)
		}
		if err := purge.wait(t); err != nil {
			t.Fatalf("round %d: purge: %v", round, err)
		}
		switch {
		case len(restored) == len(ids) && len(purged) == 0:
			for _, id := range ids {
				if event, err := store.GetEvent(r.admin.In(ctx), id); err != nil || event.DeletedAt != nil {
					t.Fatalf("round %d: expected %s live, got %#v (%v)", round, id, event, err)
				}
			}
		case len(purged) == len(ids) && len(restored) == 0:
			for _, id := range ids {
				if _, purged := r.eventRow(t, id); !purged {
					t.Fatalf("round %d: expected %s purged", round, id)
				}
			}
		default:
			t.Fatalf("round %d: expected one complete winner, restored %v purged %v", round, restored, purged)
		}
	}
}

// Two agent batches that name the same new events in opposite orders do not
// deadlock: each inserts in id order, so the later one waits for the earlier
// and then counts the shared events as duplicates. Each batch first stalls on
// an event of its own that another transaction is inserting, after the old
// request-order insert would have taken the first shared id, so that both
// reach the shared ids together.
func TestPostgresBatchIngestsSharingNewEventsDoNotDeadlock(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	event := func(clientID string) control.SecurityEvent {
		e := r.fixture.event("shared")
		e.ID = clientID
		return e
	}
	suffix := control.NewID("t")
	a, b, h1, h2 := "a-"+suffix, "b-"+suffix, "h1-"+suffix, "h2-"+suffix
	scoped := func(clientID string) string {
		return control.ScopedBatchEventID(r.fixture.app.ID, r.fixture.env.ID, r.fixture.agent.ID, clientID)
	}
	holders := []*eventLockHolder{beginEventLockHolder(t, store.db), beginEventLockHolder(t, store.db)}
	for i, clientID := range []string{h1, h2} {
		if _, err := holders[i].tx.ExecContext(ctx, `
			INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, policy_version, hook, algorithm, severity, message, attributes, occurred_at, ingested_at)
			VALUES ($1, 'hook', $2, $3, $4, 0, 'sql', '', 'low', 'held', '{}'::jsonb, now(), now())
		`, scoped(clientID), r.fixture.app.ID, r.fixture.env.ID, r.fixture.agent.ID); err != nil {
			t.Fatal(err)
		}
	}
	first, second := r.named(t, "batch-one", false), r.named(t, "batch-two", false)
	var results [2]control.EventBatchIngestResult
	one := inBackground(func() (err error) {
		results[0], err = first.IngestEventsBatch(r.fixture.asAgent(t, store), []control.SecurityEvent{event(a), event(h1), event(b)})
		return err
	})
	two := inBackground(func() (err error) {
		results[1], err = second.IngestEventsBatch(r.fixture.asAgent(t, store), []control.SecurityEvent{event(b), event(h2), event(a)})
		return err
	})
	awaitAnyWait(t, store.db, []string{"batch-one", "batch-two"}, one, two)
	for _, holder := range holders {
		rollback(holder.tx)
	}
	for i, batch := range []eventAsync{one, two} {
		if err := batch.wait(t); err != nil {
			t.Fatalf("batch %d: %v", i+1, err)
		}
	}
	accepted, deduplicated := results[0].Accepted+results[1].Accepted, results[0].Deduplicated+results[1].Deduplicated
	if accepted != 4 || deduplicated != 2 {
		t.Fatalf("expected the four events stored once and the shared two counted as duplicates, got %+v", results)
	}
	if n := countRows(t, store, `SELECT count(*) FROM event_ingest_outbox WHERE id = ANY($1::text[])`, []string{scoped(a), scoped(b), scoped(h1), scoped(h2)}); n != 4 {
		t.Fatalf("expected four stored events, got %d", n)
	}
}

// A batch reports and delivers the events it stored in the order the agent
// sent them, whatever order it inserted them in.
func TestPostgresBatchIngestDeliversInRequestOrder(t *testing.T) {
	r := openEventReplicas(t)
	var batch []control.SecurityEvent
	for i := range 6 {
		e := r.fixture.event("ordered")
		e.ID = "client-" + control.NewID("t") + "-" + string(rune('a'+i))
		batch = append(batch, e)
	}
	batch = append(batch, batch[2])
	if result, err := r.withAnalytics().IngestEventsBatch(r.fixture.asAgent(t, r.plain), batch); err != nil || result.Accepted != 6 || result.Deduplicated != 1 {
		t.Fatalf("ingest: %+v (%v)", result, err)
	}
	var want, got []string
	for _, e := range batch[:6] {
		want = append(want, control.ScopedBatchEventID(e.ApplicationID, e.EnvironmentID, e.AgentID, e.ID))
	}
	for _, row := range r.analytics.visible() {
		got = append(got, row.id)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("expected delivery in request order %v, got %v", want, got)
	}
}

// A batch stores each event once, under an id scoped to the agent that
// reported it: an id repeated within the batch is a duplicate, the same client
// id from another agent is not. Each event stored fires the rules it matches
// once, and an ingest audits nothing.
func TestPostgresBatchStoresEachAgentsEventOnceAndFiresOnce(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	other, err := storetest.RegisterAgent(ctx, store, r.fixture.app.ID, r.fixture.app.Secret, control.Agent{EnvironmentID: r.fixture.env.ID, Hostname: "events-2", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := store.CreateAlertRule(r.admin.In(ctx), control.AlertRule{ApplicationID: r.fixture.app.ID, Name: "Critical", Enabled: true, EventType: "attack", Severity: "critical", Target: "https://hooks.example.test/critical"})
	if err != nil {
		t.Fatal(err)
	}
	event := func(agentID string, message string) control.SecurityEvent {
		e := r.fixture.event(message)
		e.ID, e.Type, e.Severity, e.AgentID = "client-1", "attack", "critical", agentID
		return e
	}
	audited := countRows(t, store, `SELECT count(*) FROM audit_logs`)
	result, err := r.withAnalytics().IngestEventsBatch(r.fixture.asAgent(t, store), []control.SecurityEvent{
		event(r.fixture.agent.ID, "first"), event(r.fixture.agent.ID, "repeated"), event(other.ID, "other agent"),
	})
	if err != nil || result.Accepted != 2 || result.Deduplicated != 1 {
		t.Fatalf("expected two events stored and the repeat counted as a duplicate, got %+v (%v)", result, err)
	}
	first := control.ScopedBatchEventID(r.fixture.app.ID, r.fixture.env.ID, r.fixture.agent.ID, "client-1")
	second := control.ScopedBatchEventID(r.fixture.app.ID, r.fixture.env.ID, other.ID, "client-1")
	if first == second {
		t.Fatalf("expected the two agents' events stored under different ids, both are %s", first)
	}
	for id, want := range map[string]string{first: "first", second: "other agent"} {
		if message, _ := r.eventRow(t, id); message != want {
			t.Fatalf("expected %s to hold %q, got %q", id, want, message)
		}
	}
	var delivered []string
	for _, row := range r.analytics.visible() {
		delivered = append(delivered, row.id)
	}
	if slices.Sort(delivered); !slices.Equal(delivered, slices.Sorted(slices.Values([]string{first, second}))) {
		t.Fatalf("expected both stored events delivered to analytics, got %v", delivered)
	}
	if got := mustListDeliveries(t, store, control.AlertDeliveryQuery{RuleID: rule.ID}); len(got) != 2 {
		t.Fatalf("expected one alert per stored event, got %d", len(got))
	}
	if n := countRows(t, store, `SELECT count(*) FROM audit_logs`); n != audited {
		t.Fatalf("expected an ingest to audit nothing, got %d new entries", n-audited)
	}
}
