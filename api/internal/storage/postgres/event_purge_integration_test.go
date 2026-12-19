package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// purgeFrom purges events as another replica, one with analytics.
func (r *eventReplicas) purge(t *testing.T, ids ...string) {
	t.Helper()
	if changed, err := r.withAnalytics().PurgeEvents(t.Context(), r.adminID, ids); err != nil || !slices.Equal(changed, ids) {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
}

// Whatever a purge does while a delivery that claimed the event is in
// flight, the event is gone from analytics at the end: the delivery either
// finds the event purged before it sends, or removes what it inserted, or
// leaves it to the purge's final deletion, which no delivery can outlive.
func TestPostgresPurgeLeavesNothingInAnalyticsInAnyInterleaving(t *testing.T) {
	ctx := t.Context()
	// inFlight starts a drain whose insert is held, and returns once it is.
	inFlight := func(t *testing.T, r *eventReplicas) (resume func(), drained eventAsync) {
		t.Helper()
		inserting, release := make(chan struct{}), make(chan struct{})
		r.analytics.holdInserts(func(context.Context) { close(inserting); <-release })
		drained = inBackground(func() error {
			_, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute)
			return err
		})
		<-inserting
		return func() { close(release) }, drained
	}
	for _, scenario := range []struct {
		name string
		run  func(t *testing.T, r *eventReplicas, id string)
	}{
		{"purge before the claimed delivery resumes", func(t *testing.T, r *eventReplicas, id string) {
			worker := r.withAnalytics()
			claimed, err := worker.ClaimEventOutbox(ctx, "worker-a:claim", 10, time.Minute)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claim: %v (%v)", claimed, err)
			}
			r.purge(t, id)
			if sent, err := worker.deliverClaimed(ctx, "worker-a:claim", claimed); err != nil || sent != 0 {
				t.Fatalf("expected the purged event not to be sent, sent %d (%v)", sent, err)
			}
			if r.analytics.insertCount() != 0 {
				t.Fatal("expected no insert of a purged event")
			}
		}},
		{"purge while the insert is in flight", func(t *testing.T, r *eventReplicas, id string) {
			resume, drained := inFlight(t, r)
			r.purge(t, id)
			resume()
			if err := drained.wait(t); err != nil {
				t.Fatal(err)
			}
			if r.analytics.has(id) {
				t.Fatal("expected the delivery to remove what it inserted after the purge")
			}
		}},
		{"purge after the insert", func(t *testing.T, r *eventReplicas, id string) {
			if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute); err != nil || drained != 1 {
				t.Fatalf("drain: %d (%v)", drained, err)
			}
			if !r.analytics.has(id) {
				t.Fatal("expected the event in analytics before the purge")
			}
			r.purge(t, id)
			if r.analytics.has(id) {
				t.Fatal("expected the purge to remove the delivered event at once")
			}
		}},
		{"purge while the insert is in flight and removal by the delivery fails", func(t *testing.T, r *eventReplicas, id string) {
			resume, drained := inFlight(t, r)
			r.purge(t, id)
			r.analytics.failDeletions(errAnalyticsDown)
			resume()
			if err := drained.wait(t); err != nil {
				t.Fatal(err)
			}
			if !r.analytics.has(id) {
				t.Fatal("expected the late insert to stay until the purge's final deletion")
			}
			r.analytics.failDeletions(nil)
		}},
		{"purge between the insert and its settlement", func(t *testing.T, r *eventReplicas, id string) {
			landed, release := make(chan struct{}), make(chan struct{})
			r.analytics.mu.Lock()
			r.analytics.afterInsert = func() { close(landed); <-release }
			r.analytics.mu.Unlock()
			drained := inBackground(func() error {
				_, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute)
				return err
			})
			<-landed
			r.purge(t, id)
			close(release)
			if err := drained.wait(t); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := openEventReplicas(t)
			id := r.recycled(t, 1)[0]
			scenario.run(t, r, id)
			r.finishPurges(t)
			if r.analytics.has(id) {
				t.Fatal("expected the event to be absent from analytics at the end")
			}
			assertTombstones(t, r.plain.db, []string{id})
		})
	}
}

// A delivery sends under the time left on its lease and never after it: an
// expired claim sends nothing, and the deadline of what it sends is the lease.
func TestPostgresDeliveryNeverOutlivesItsLease(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.fixture.ingest(t, r.plain, "leased")

	worker := r.withAnalytics()
	if drained, err := worker.DrainEventOutboxWithLease(ctx, "worker-a", 10, 45*time.Second); err != nil || drained != 1 {
		t.Fatalf("drain: %d (%v)", drained, err)
	}
	if len(r.analytics.timeLeft) != 1 || r.analytics.timeLeft[0] <= 0 || r.analytics.timeLeft[0] > 45*time.Second {
		t.Fatalf("expected the insert to run under the 45 s lease, got %v", r.analytics.timeLeft)
	}

	other := r.fixture.ingest(t, r.plain, "expired")
	claimed, err := worker.ClaimEventOutbox(ctx, "worker-a:late", 10, 30*time.Second)
	if err != nil || len(claimed) != 1 || claimed[0].ID != other {
		t.Fatalf("claim: %v (%v)", claimed, err)
	}
	r.advance(t, 31*time.Second)
	if sent, err := worker.deliverClaimed(ctx, "worker-a:late", claimed); err != nil || sent != 0 {
		t.Fatalf("expected an expired claim to send nothing, sent %d (%v)", sent, err)
	}
	if r.analytics.has(other) || r.analytics.insertCount() != 1 {
		t.Fatal("expected no insert of an event whose lease ran out")
	}
	if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-b", 10, time.Minute); err != nil || drained != 1 || !r.analytics.has(other) {
		t.Fatalf("expected another worker to take the expired event over, drained %d (%v)", drained, err)
	}
	_ = id
}

// A purge deletes for good only after every lease a delivery held on its
// events has run out, however long that is, and after the margin when none is
// held.
func TestPostgresPurgeWaitsOutTheLeasesOnItsEvents(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	leased := r.fixture.ingest(t, r.plain, "leased")
	delivered := r.fixture.ingest(t, r.plain, "delivered")
	if _, err := r.withAnalytics().ClaimEventOutbox(ctx, "worker-a:long", 10, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	// delivered finished; leased is still in flight under a long lease.
	if _, err := r.plain.db.ExecContext(ctx, `UPDATE event_ingest_outbox SET delivered_to_clickhouse_at = now(), claimed_by = NULL, lease_until = NULL WHERE id = $1`, delivered); err != nil {
		t.Fatal(err)
	}
	var leaseUntil time.Time
	if err := r.plain.db.QueryRowContext(ctx, `SELECT lease_until FROM event_ingest_outbox WHERE id = $1`, leased).Scan(&leaseUntil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.plain.DeleteEvents(ctx, r.adminID, []string{leased, delivered}); err != nil {
		t.Fatal(err)
	}
	r.purge(t, leased)
	jobs := r.jobs(t)
	if len(jobs) != 1 || !jobs[0].finalAt.Equal(leaseUntil.UTC().Add(eventPurgeMargin)) {
		t.Fatalf("expected the final deletion %s after the 10 minute lease ends (%s), got %+v", eventPurgeMargin, leaseUntil, jobs)
	}

	before := r.databaseNow(t)
	r.purge(t, delivered)
	after := r.databaseNow(t)
	jobs = r.jobs(t)
	if len(jobs) != 2 {
		t.Fatalf("expected a job for each purge, got %+v", jobs)
	}
	last := jobs[0]
	if jobs[0].eventIDs != delivered {
		last = jobs[1]
	}
	if last.finalAt.Before(before.Add(eventPurgeMargin)) || last.finalAt.After(after.Add(eventPurgeMargin)) {
		t.Fatalf("expected the final deletion %s after the purge when no lease is held, got %s (purged between %s and %s)", eventPurgeMargin, last.finalAt, before, after)
	}
}

// A purge of an event that may have reached analytics queues its deletion
// whatever the purging replica is configured with, and only a replica with
// analytics ever claims or ends the job.
func TestPostgresReplicaWithoutAnalyticsLeavesPurgeJobsPending(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	delivered := r.fixture.ingest(t, r.withAnalytics(), "delivered")
	if !r.analytics.has(delivered) {
		t.Fatal("expected the inline delivery")
	}
	untouched := r.fixture.ingest(t, r.plain, "never sent")
	if _, err := r.plain.DeleteEvents(ctx, r.adminID, []string{delivered, untouched}); err != nil {
		t.Fatal(err)
	}

	plain := r.withoutAnalytics()
	if changed, err := plain.PurgeEvents(ctx, r.adminID, []string{delivered, untouched}); err != nil || len(changed) != 2 {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
	jobs := r.jobs(t)
	if len(jobs) != 1 || jobs[0].eventIDs != delivered || jobs[0].claimedBy.Valid {
		t.Fatalf("expected one unclaimed job for the delivered event, got %+v", jobs)
	}
	if message, _ := r.eventRow(t, delivered); message == "" {
		t.Fatal("expected the payload to stay until analytics is cleared")
	}
	assertTombstones(t, r.plain.db, []string{untouched})
	if !r.analytics.has(delivered) {
		t.Fatal("the replica without analytics cannot have deleted it")
	}

	r.advance(t, time.Hour)
	if finished, err := plain.ProcessEventPurges(ctx, "no-analytics", 10, time.Minute); err != nil || finished != 0 {
		t.Fatalf("expected a replica without analytics to leave the job, finished %d (%v)", finished, err)
	}
	if len(r.jobs(t)) != 1 {
		t.Fatalf("expected the job to survive, got %+v", r.jobs(t))
	}

	r.finishPurges(t)
	if r.analytics.has(delivered) {
		t.Fatal("expected a replica with analytics to delete it")
	}
	assertTombstones(t, r.plain.db, []string{delivered, untouched})
}

// A replica restarted without a ClickHouse connection while a purge is
// half done does not discard it.
func TestPostgresPurgeSurvivesARestartWithoutAnalytics(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.fixture.ingest(t, r.withAnalytics(), "delivered")
	if _, err := r.plain.DeleteEvents(ctx, r.adminID, []string{id}); err != nil {
		t.Fatal(err)
	}
	r.analytics.failDeletions(errAnalyticsDown)
	if changed, err := r.withAnalytics().PurgeEvents(ctx, r.adminID, []string{id}); err != nil || len(changed) != 1 {
		t.Fatalf("expected the purge to commit while analytics is down, got %v (%v)", changed, err)
	}
	r.advance(t, time.Hour)
	restarted := r.withoutAnalytics()
	if finished, err := restarted.ProcessEventPurges(ctx, "restarted", 10, time.Minute); err != nil || finished != 0 {
		t.Fatalf("expected no work without analytics, finished %d (%v)", finished, err)
	}
	if jobs := r.jobs(t); len(jobs) != 1 || jobs[0].attempts != 1 {
		t.Fatalf("expected the failed job to survive the restart, got %+v", jobs)
	}
	r.analytics.failDeletions(nil)
	r.finishPurges(t)
	if r.analytics.has(id) {
		t.Fatal("expected the event to leave analytics once a replica with it ran the job")
	}
}

// Failed deletions are retried with a growing delay counted from the failure,
// across restarts and replicas that share only the database's clock, and the
// payload stays until the deletion that starts after the final time succeeds.
func TestPostgresPurgeRetriesAcrossRestartsAndReplicas(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.deliveredRecycled(t, 1)[0]
	r.analytics.failDeletions(errAnalyticsDown)

	first := r.withAnalytics()
	if changed, err := first.PurgeEvents(ctx, r.adminID, []string{id}); err != nil || len(changed) != 1 {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
	if jobs := r.jobs(t); len(jobs) != 1 || jobs[0].attempts != 1 || jobs[0].claimedBy.Valid {
		t.Fatalf("expected a released job after one attempt, got %+v", jobs)
	}

	// The retry is not due yet: a restarted replica finds nothing to do.
	second := r.withAnalytics()
	if finished, err := second.ProcessEventPurges(ctx, "second", 10, time.Minute); err != nil || finished != 0 {
		t.Fatalf("expected the retry to wait, finished %d (%v)", finished, err)
	}
	if r.analytics.deletionCount() != 0 {
		t.Fatal("expected no deletion before the retry is due")
	}

	r.advance(t, eventPurgeRetryStep)
	if _, err := second.ProcessEventPurges(ctx, "second", 10, time.Minute); err == nil {
		t.Fatal("expected the second attempt to fail")
	}
	if jobs := r.jobs(t); len(jobs) != 1 || jobs[0].attempts != 2 || !jobs[0].dueAt.After(r.databaseNow(t).Add(eventPurgeRetryStep)) {
		t.Fatalf("expected the delay to grow to two steps, got %+v", jobs)
	}

	// Another replica takes over once analytics is back; its deletion
	// precedes the final time, so the job waits for it.
	r.analytics.failDeletions(nil)
	// The events held a long lease when purged, so final_at is still ahead.
	if _, err := r.plain.db.ExecContext(ctx, `UPDATE event_purges SET final_at = clock_timestamp() + interval '10 minutes', due_at = clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	third := r.withAnalytics()
	if finished, err := third.ProcessEventPurges(ctx, "third", 10, time.Minute); err != nil || finished != 0 {
		t.Fatalf("expected a deletion before the final time to leave the job, finished %d (%v)", finished, err)
	}
	jobs := r.jobs(t)
	if len(jobs) != 1 || jobs[0].attempts != 0 || !jobs[0].dueAt.Equal(jobs[0].finalAt) {
		t.Fatalf("expected the job due at its final time, got %+v", jobs)
	}

	// The final deletion fails once more: the payload stays and the job retries.
	r.advance(t, time.Hour)
	r.analytics.failDeletions(errAnalyticsDown)
	if _, err := third.ProcessEventPurges(ctx, "third", 10, time.Minute); err == nil {
		t.Fatal("expected the final deletion to fail")
	}
	if message, _ := r.eventRow(t, id); message == "" || len(r.jobs(t)) != 1 {
		t.Fatalf("expected the payload and the job to stay, got message %q jobs %+v", message, r.jobs(t))
	}
	r.analytics.failDeletions(nil)
	r.advance(t, time.Hour)
	if finished, err := r.withAnalytics().ProcessEventPurges(ctx, "fourth", 10, time.Minute); err != nil || finished != 1 {
		t.Fatalf("expected the job to end, finished %d (%v)", finished, err)
	}
	assertTombstones(t, r.plain.db, []string{id})
}

// A retry is due after the delay counted from when the attempt failed, not
// from when it started: an attempt that spent a while failing is not due again
// at once.
func TestPostgresPurgeRetryCountsFromTheFailure(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.deliveredRecycled(t, 1)[0]
	r.analytics.failDeletions(errAnalyticsDown)
	reached, release := make(chan struct{}), make(chan struct{})
	r.analytics.holdDeletions(func() { close(reached); <-release })
	purging := inBackground(func() error {
		_, err := r.withAnalytics().PurgeEvents(ctx, r.adminID, []string{id})
		return err
	})
	<-reached
	released := r.databaseNow(t)
	close(release)
	if err := purging.wait(t); err != nil {
		t.Fatal(err)
	}
	jobs := r.jobs(t)
	if len(jobs) != 1 || jobs[0].dueAt.Before(released.Add(eventPurgeRetryStep)) {
		t.Fatalf("expected the retry %s after the failure at %s, got %+v", eventPurgeRetryStep, released, jobs)
	}
}

// A run whose lease ran out and whose job another replica took over cannot
// finish, reschedule or release it; the job is the new holder's.
func TestPostgresPurgeTakeoverFencesTheOldRun(t *testing.T) {
	ctx := t.Context()
	for _, outcome := range []struct {
		name        string
		oldRunFails bool
	}{{"old run succeeds late", false}, {"old run fails late", true}} {
		t.Run(outcome.name, func(t *testing.T) {
			r := openEventReplicas(t)
			id := r.deliveredRecycled(t, 1)[0]
			r.analytics.failDeletions(errAnalyticsDown)
			// The job exists, unclaimed, retry due at once after time passes.
			if _, err := r.withAnalytics().PurgeEvents(ctx, r.adminID, []string{id}); err != nil {
				t.Fatal(err)
			}
			r.analytics.failDeletions(nil)
			r.advance(t, time.Hour)

			reached, release := make(chan struct{}), make(chan struct{})
			r.analytics.holdDeletions(func() { close(reached); <-release })
			old := inBackground(func() error {
				finished, err := r.withAnalytics().ProcessEventPurges(ctx, "old", 10, time.Minute)
				if finished != 0 {
					t.Errorf("expected the old run not to finish the job, finished %d", finished)
				}
				return err
			})
			<-reached
			r.analytics.holdDeletions(nil)
			// The old run's lease runs out; another replica takes the job over and ends it.
			r.advance(t, time.Hour)
			if finished, err := r.withAnalytics().ProcessEventPurges(ctx, "new", 10, time.Minute); err != nil || finished != 1 {
				t.Fatalf("expected the new run to end the job, finished %d (%v)", finished, err)
			}
			if outcome.oldRunFails {
				r.analytics.failDeletions(errAnalyticsDown)
			}
			close(release)
			err := old.wait(t)
			if !errors.Is(err, control.ErrLeaseLost) {
				t.Fatalf("expected the old run to learn it lost the lease, got %v", err)
			}
			if jobs := r.jobs(t); len(jobs) != 0 {
				t.Fatalf("expected the job the new run ended to stay ended, got %+v", jobs)
			}
			assertTombstones(t, r.plain.db, []string{id})
		})
	}
}

// Jobs are claimed one at a time, so a run holds only the job it is working
// on, under a token of its own, and leaves the rest to other replicas.
func TestPostgresPurgeJobsAreClaimedOneAtATime(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	a, b := r.deliveredRecycled(t, 1)[0], r.deliveredRecycled(t, 1)[0]
	r.analytics.failDeletions(errAnalyticsDown)
	for _, id := range []string{a, b} {
		if _, err := r.withAnalytics().PurgeEvents(ctx, r.adminID, []string{id}); err != nil {
			t.Fatal(err)
		}
	}
	r.analytics.failDeletions(nil)
	r.advance(t, time.Hour)

	reached, release := make(chan struct{}), make(chan struct{})
	r.analytics.holdDeletions(func() {
		r.analytics.holdDeletions(nil)
		close(reached)
		<-release
	})
	running := inBackground(func() error {
		finished, err := r.withAnalytics().ProcessEventPurges(ctx, "worker-a", 10, time.Minute)
		if finished != 2 {
			t.Errorf("expected both jobs to end, finished %d", finished)
		}
		return err
	})
	<-reached
	var held, tokens int
	if err := r.plain.db.QueryRowContext(ctx, `SELECT count(*), count(DISTINCT claimed_by) FROM event_purges WHERE claimed_by IS NOT NULL`).Scan(&held, &tokens); err != nil || held != 1 || tokens != 1 {
		t.Fatalf("expected the run to hold only the job it works on, holds %d under %d tokens (%v)", held, tokens, err)
	}
	close(release)
	if err := running.wait(t); err != nil {
		t.Fatal(err)
	}
	if jobs := r.jobs(t); len(jobs) != 0 {
		t.Fatalf("expected both jobs to end, got %+v", jobs)
	}
}

// Maintenance cleanup keeps a tombstone whose purge still owes analytics a
// deletion, so a replay accepted after the cleanup cannot be deleted by the
// old job; it removes the tombstone once the job has ended.
func TestPostgresCleanupKeepsTombstonesWithAPurgeOwed(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	owed := r.fixture.ingest(t, r.withAnalytics(), "delivered")
	free := r.fixture.ingest(t, r.plain, "never sent")
	if _, err := r.plain.DeleteEvents(ctx, r.adminID, []string{owed, free}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.withoutAnalytics().PurgeEvents(ctx, r.adminID, []string{owed, free}); err != nil {
		t.Fatal(err)
	}
	request := control.MaintenanceCleanupRequest{Before: time.Now().Add(time.Hour), IncludeEvents: true, Confirmation: "CLEAR_OPERATIONAL_DATA"}
	report, err := r.plain.MaintenanceCleanup(ctx, r.adminID, request)
	if err != nil || report.Counts["events"] < 1 {
		t.Fatalf("cleanup: %+v (%v)", report, err)
	}
	var remaining []string
	rows, err := r.plain.db.QueryContext(ctx, `SELECT id FROM event_ingest_outbox WHERE id = ANY($1::text[]) ORDER BY id`, []string{owed, free})
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		remaining = append(remaining, id)
	}
	rows.Close()
	if !slices.Equal(remaining, []string{owed}) {
		t.Fatalf("expected only the tombstone with a purge owed to stay, got %v", remaining)
	}
	r.finishPurges(t)
	if _, err := r.plain.MaintenanceCleanup(ctx, r.adminID, request); err != nil {
		t.Fatal(err)
	}
	if message, _ := r.eventRowIfAny(t, owed); message != "gone" {
		t.Fatalf("expected the tombstone to go once its purge ended, got %q", message)
	}
}

func (r *eventReplicas) eventRowIfAny(t *testing.T, id string) (string, bool) {
	t.Helper()
	var count int
	if err := r.plain.db.QueryRowContext(t.Context(), `SELECT count(*) FROM event_ingest_outbox WHERE id = $1`, id).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		return "gone", false
	}
	return "present", true
}
