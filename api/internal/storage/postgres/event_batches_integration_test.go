package postgres

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// createOperator creates a user who is not an administrator, entitled to the
// applications named (every one when none is).
func createOperator(t *testing.T, store *Store, adminID string, name string, applicationIDs ...string) control.User {
	t.Helper()
	user, err := store.CreateUser(t.Context(), adminID, control.User{
		Email: name + "@example.test", Name: name, Roles: []control.Role{control.RoleSecurityEngineer}, AllowedApplicationIDs: applicationIDs,
	}, "operator-password-1")
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	return user
}

// insertEventRow stores an event under an id of the test's choosing.
func insertEventRow(t *testing.T, store *Store, fixture eventFixture, id string, extra string) {
	t.Helper()
	if _, err := store.db.ExecContext(t.Context(), `
		INSERT INTO event_ingest_outbox (id, type, application_id, environment_id, agent_id, policy_version, hook, algorithm, severity, message, attributes, occurred_at, ingested_at`+extra+`)
	`, id, fixture.app.ID, fixture.env.ID, fixture.agent.ID); err != nil {
		t.Fatalf("insert %s: %v", id, err)
	}
}

// Restore and purge of the same events race for their locks. Both wait for
// a lock held on the batch; whichever then wins takes the whole batch and the
// other finds nothing left for it, as in either serial order.
func TestPostgresRestoreAndPurgeHaveOneCompleteWinner(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	restorer, purger := r.named(t, "restorer", false), r.named(t, "purger", false)
	for round := range 4 {
		ids := r.recycled(t, 6)
		holder := beginEventLockHolder(t, store.db)
		holder.exec(t, `SELECT id FROM event_ingest_outbox WHERE id = $1 FOR UPDATE`, slices.Sorted(slices.Values(ids))[0])
		reversed := slices.Clone(ids)
		slices.Reverse(reversed)
		var restored, purged []string
		restore := inBackground(func() (err error) { restored, err = restorer.RestoreEvents(ctx, r.adminID, ids); return })
		purge := inBackground(func() (err error) { purged, err = purger.PurgeEvents(ctx, r.adminID, reversed); return })
		awaitWaiting(t, store.db, holder.pid, []string{"restorer", "purger"}, restore, purge)
		holder.commit(t)
		if err := restore.wait(t); err != nil {
			t.Fatalf("round %d: restore: %v", round, err)
		}
		if err := purge.wait(t); err != nil {
			t.Fatalf("round %d: purge: %v", round, err)
		}
		switch {
		case len(restored) == len(ids) && len(purged) == 0:
			for _, id := range ids {
				if event, err := store.GetEvent(ctx, id); err != nil || event.DeletedAt != nil {
					t.Fatalf("round %d: expected %s live, got %#v (%v)", round, id, event, err)
				}
			}
		case len(purged) == len(ids) && len(restored) == 0:
			for _, id := range ids {
				if _, err := store.GetEvent(ctx, id); !errors.Is(err, control.ErrNotFound) {
					t.Fatalf("round %d: expected %s purged, got %v", round, id, err)
				}
			}
		default:
			t.Fatalf("round %d: expected one complete winner, restored %v purged %v", round, restored, purged)
		}
	}
}

// A scoped actor's batch is judged against their entitlements as they are
// when the locks are held. An application deleted after the edge authorized
// the request, which makes its events foreign to the actor, refuses the whole
// batch and changes nothing.
func TestPostgresBatchRefusedWhenAnApplicationIsDeletedUnderIt(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	other := newEventFixture(t, store, r.adminID)
	own, foreign := r.fixture.ingest(t, store, "own"), other.ingest(t, store, "doomed")
	if _, err := store.DeleteEvents(ctx, r.adminID, []string{own, foreign}); err != nil {
		t.Fatal(err)
	}
	operator := createOperator(t, store, r.adminID, "scoped", r.fixture.app.ID, other.app.ID)

	// The deletion of the other application is in flight: it holds the
	// application's row and has not committed.
	holder := beginEventLockHolder(t, store.db)
	holder.exec(t, `UPDATE applications SET deleted_at = now() WHERE id = $1`, other.app.ID)
	var purged []string
	purger := r.named(t, "purger", false)
	purge := inBackground(func() (err error) { purged, err = purger.PurgeEvents(ctx, operator.ID, []string{own, foreign}); return })
	awaitWaiting(t, store.db, holder.pid, []string{"purger"}, purge)
	holder.commit(t)
	if err := purge.wait(t); !errors.Is(err, control.ErrForbidden) || len(purged) != 0 {
		t.Fatalf("expected the whole batch refused, got %v (%v)", purged, err)
	}
	for _, id := range []string{own, foreign} {
		if _, purged := r.eventRow(t, id); purged {
			t.Fatalf("expected %s to stay in the recycle bin", id)
		}
	}
	if n := countRows(t, store, `SELECT count(*) FROM audit_logs WHERE action = 'event.recycle.purge'`); n != 0 {
		t.Fatalf("expected no purge to be audited, got %d", n)
	}
}

// Deleting a user while that user's batch of events is in flight neither
// deadlocks nor loses the deleter's email: the batch locks the user before
// the events, so the deletion waits for it.
func TestPostgresUserDeletionDuringABatchDoesNotDeadlock(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	operator := createOperator(t, store, r.adminID, "leaving")
	first, second := "evt_a_"+control.NewID("t"), "evt_b_"+control.NewID("t")
	insertEventRow(t, store, r.fixture, first, `) VALUES ($1, 'hook', $2, $3, $4, 0, 'sql', '', 'low', 'x', '{}'::jsonb, now(), now()`)
	insertEventRow(t, store, r.fixture, second, `) VALUES ($1, 'hook', $2, $3, $4, 0, 'sql', '', 'low', 'x', '{}'::jsonb, now(), now()`)
	// The first event is already in the bin, put there by the operator.
	if _, err := store.db.ExecContext(ctx, `UPDATE event_ingest_outbox SET deleted_at = now(), deleted_by = $2, deleted_by_email = $3 WHERE id = $1`, first, operator.ID, operator.Email); err != nil {
		t.Fatal(err)
	}

	holder := beginEventLockHolder(t, store.db)
	holder.exec(t, `SELECT id FROM event_ingest_outbox WHERE id = $1 FOR UPDATE`, first)
	batcher, deleter := r.named(t, "batcher", false), r.named(t, "user-deleter", false)
	batch := inBackground(func() error {
		_, err := batcher.DeleteEvents(ctx, operator.ID, []string{first, second})
		return err
	})
	awaitWaiting(t, store.db, holder.pid, []string{"batcher"}, batch)
	leaving := inBackground(func() error {
		_, err := deleter.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, operator.ID)
		return err
	})
	awaitWaiting(t, store.db, holder.pid, []string{"user-deleter"}, leaving)
	holder.commit(t)
	if err := batch.wait(t); err != nil {
		t.Fatalf("batch: %v", err)
	}
	if err := leaving.wait(t); err != nil {
		t.Fatalf("user deletion: %v", err)
	}
	for _, id := range []string{first, second} {
		var by *string
		var email string
		if err := store.db.QueryRowContext(ctx, `SELECT deleted_by, COALESCE(deleted_by_email, '') FROM event_ingest_outbox WHERE id = $1`, id).Scan(&by, &email); err != nil {
			t.Fatal(err)
		}
		if by != nil || email != operator.Email {
			t.Fatalf("expected %s to name the deleter by email only, got user %v email %q", id, by, email)
		}
	}
}

// Outbox completion locks the events it settles in id order, as every writer
// of several events does, so it never holds one event while it waits for a
// lower one that a recycle batch holds while waiting for it.
func TestPostgresOutboxCompletionLocksEventsInIdOrder(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	high, low := "evt_2_"+control.NewID("t"), "evt_1_"+control.NewID("t")
	// The higher id is stored first, so an update that takes rows as they
	// come reaches it first.
	for _, id := range []string{high, low} {
		insertEventRow(t, store, r.fixture, id, `, claimed_by, lease_until) VALUES ($1, 'hook', $2, $3, $4, 0, 'sql', '', 'low', 'x', '{}'::jsonb, now(), now(), 'token', now() + interval '1 hour'`)
	}
	holder := beginEventLockHolder(t, store.db)
	holder.exec(t, `SELECT id FROM event_ingest_outbox WHERE id = $1 FOR UPDATE`, low)
	completer := r.named(t, "completer", false)
	completing := inBackground(func() error { return completer.CompleteEventOutboxDelivery(ctx, "token", []string{high, low}) })
	awaitWaiting(t, store.db, holder.pid, []string{"completer"}, completing)

	probe, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(probe)
	var id string
	if err := probe.QueryRowContext(ctx, `SELECT id FROM event_ingest_outbox WHERE id = $1 FOR UPDATE NOWAIT`, high).Scan(&id); err != nil {
		t.Fatalf("expected the higher event to be free while completion waits for the lower one: %v", err)
	}
	rollback(probe)
	holder.commit(t)
	if err := completing.wait(t); err != nil {
		t.Fatalf("completion: %v", err)
	}
}

// Events recycled before deleted_by_email existed get it from the user the
// migration finds them under, so deleting that user afterwards leaves the
// deleter named.
func TestPostgresMigrationBackfillsTheEmailOfDeletersBeforeTheyAreDeleted(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	operator := createOperator(t, store, r.adminID, "early")
	id := r.fixture.ingest(t, store, "recycled before")
	if _, err := store.DeleteEvents(ctx, operator.ID, []string{id}); err != nil {
		t.Fatal(err)
	}
	// Rebuild an installation from before the column: it knew the deleter
	// only through deleted_by.
	if _, err := store.db.ExecContext(ctx, `UPDATE event_ingest_outbox SET deleted_by_email = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(all, func(m migrations.Migration) bool { return strings.Contains(m.Name, "browse_and_purge_events") })
	if i < 0 {
		t.Fatal("events migration not found")
	}
	if _, err := store.db.ExecContext(ctx, all[i].SQL); err != nil {
		t.Fatalf("run the migration: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, operator.ID); err != nil {
		t.Fatal(err)
	}
	event, err := store.GetEvent(ctx, id)
	if err != nil || event.DeletedBy == nil || event.DeletedBy.UserID != "" || event.DeletedBy.Email != operator.Email {
		t.Fatalf("expected the deleter named by email after their deletion, got %#v (%v)", event.DeletedBy, err)
	}
}

// An actor demoted to viewer after the edge authorized their batch, by a
// change that commits while the batch waits for the actor's row, is refused:
// the batch judges the role the actor holds once it has the row.
func TestPostgresBatchRefusedWhenTheActorIsDemotedUnderIt(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	id := r.recycled(t, 1)[0]
	operator := createOperator(t, store, r.adminID, "demoted")
	demotion := beginEventLockHolder(t, store.db)
	demotion.exec(t, `UPDATE users SET roles = '{viewer}' WHERE id = $1`, operator.ID)
	purger := r.named(t, "purger", false)
	var purged []string
	purge := inBackground(func() (err error) { purged, err = purger.PurgeEvents(ctx, operator.ID, []string{id}); return })
	awaitWaiting(t, store.db, demotion.pid, []string{"purger"}, purge)
	demotion.commit(t)
	if err := purge.wait(t); !errors.Is(err, control.ErrForbidden) || len(purged) != 0 {
		t.Fatalf("expected the demoted actor's batch refused, got %v (%v)", purged, err)
	}
	if _, purged := r.eventRow(t, id); purged {
		t.Fatal("expected the event to stay in the recycle bin")
	}
}

// An event that appears, under an application the batch did not lock, after
// the batch read which applications own its events counts as an id that
// names no event: the batch is refused whole even for an administrator.
func TestPostgresBatchRefusesAnEventUnderAnApplicationItDidNotLock(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	store := r.plain
	other := newEventFixture(t, store, r.adminID)
	existing := r.fixture.ingest(t, store, "existing")
	late := "evt_late_" + control.NewID("t")
	actorRow := beginEventLockHolder(t, store.db)
	actorRow.exec(t, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, r.adminID)
	batcher := r.named(t, "batcher", false)
	var changed []string
	batch := inBackground(func() (err error) {
		changed, err = batcher.DeleteEvents(ctx, r.adminID, []string{existing, late})
		return
	})
	awaitWaiting(t, store.db, actorRow.pid, []string{"batcher"}, batch)
	insertEventRow(t, store, other, late, `) VALUES ($1, 'hook', $2, $3, $4, 0, 'sql', '', 'low', 'x', '{}'::jsonb, now(), now()`)
	actorRow.commit(t)
	var invalid control.ValidationError
	if err := batch.wait(t); !errors.As(err, &invalid) || len(changed) != 0 || len(invalid.Fields) != 1 || invalid.Fields[0].Path != "/ids/1" || invalid.Fields[0].Code != control.FieldNotFound {
		t.Fatalf("expected the late event named as not found and nothing changed, got %v (%v)", changed, err)
	}
	if n := countRows(t, store, `SELECT count(*) FROM event_ingest_outbox WHERE id = ANY($1::text[]) AND deleted_at IS NOT NULL`, []string{existing, late}); n != 0 {
		t.Fatalf("expected neither event recycled, got %d", n)
	}
}
