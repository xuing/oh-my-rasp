package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// However a purge and a delivery of the same event interleave, reads of
// analytics never show the event once the purge has committed and its
// retraction has run: a data row that lands later stays behind its tombstone.
// No interleaving needs the delivery to finish in time.
func TestPostgresPurgeHidesTheEventInAnalyticsInEveryInterleaving(t *testing.T) {
	ctx := t.Context()
	for _, scenario := range []struct {
		name string
		run  func(t *testing.T, r *eventReplicas, id string)
	}{
		{"the purge and its retraction finish before a claimed delivery sends", func(t *testing.T, r *eventReplicas, id string) {
			worker := r.withAnalytics()
			claimed, err := worker.claimEventOutbox(ctx, "worker-a:claim", 10, time.Minute)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claim: %v (%v)", claimed, err)
			}
			r.purge(t, id)
			if len(r.retractions(t)) != 0 {
				t.Fatalf("expected the purge's retraction to have run, left %+v", r.retractions(t))
			}
			if sent, err := worker.deliverClaimed(ctx, "worker-a:claim", claimed); err != nil || sent != 1 {
				t.Fatalf("expected the late delivery to land, sent %d (%v)", sent, err)
			}
			if r.analytics.dataRows(id) != 1 {
				t.Fatalf("expected the late data row stored behind its tombstone, got %d rows", r.analytics.dataRows(id))
			}
		}},
		{"the purge finishes while the insert is in flight", func(t *testing.T, r *eventReplicas, id string) {
			inserting, release := make(chan struct{}), make(chan struct{})
			r.analytics.set(func(a *analyticsStore) { a.beforeProject = func(context.Context) { close(inserting); <-release } })
			drained := inBackground(func() error {
				_, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute)
				return err
			})
			<-inserting
			r.analytics.set(func(a *analyticsStore) { a.beforeProject = nil })
			r.purge(t, id)
			if len(r.retractions(t)) != 0 {
				t.Fatalf("expected the retraction to end while the insert is held, left %+v", r.retractions(t))
			}
			close(release)
			if err := drained.wait(t); err != nil {
				t.Fatal(err)
			}
		}},
		{"the purge lands after the insert, before its settlement", func(t *testing.T, r *eventReplicas, id string) {
			landed, release := make(chan struct{}), make(chan struct{})
			r.analytics.set(func(a *analyticsStore) { a.afterProject = func() { close(landed); <-release } })
			drained := inBackground(func() error {
				_, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute)
				return err
			})
			<-landed
			r.analytics.set(func(a *analyticsStore) { a.afterProject = nil })
			r.purge(t, id)
			close(release)
			if err := drained.wait(t); err != nil {
				t.Fatal(err)
			}
		}},
		{"the purge lands after a settled delivery", func(t *testing.T, r *eventReplicas, id string) {
			if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute); err != nil || drained != 1 {
				t.Fatalf("drain: %d (%v)", drained, err)
			}
			r.purge(t, id)
			if r.analytics.dataRows(id) != 0 {
				t.Fatal("expected the retraction to remove the delivered row at once")
			}
		}},
		{"the delivering worker is lost after its insert and the purge runs on a replica without analytics", func(t *testing.T, r *eventReplicas, id string) {
			r.analytics.set(func(a *analyticsStore) { a.loseAcknowledgement = true })
			if _, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker-a", 10, time.Minute); !errors.Is(err, errAcknowledgementLost) {
				t.Fatalf("expected the delivery to miss its acknowledgement, got %v", err)
			}
			r.analytics.set(func(a *analyticsStore) { a.loseAcknowledgement = false })
			if changed, err := r.withoutAnalytics().PurgeEvents(r.admin.In(ctx), []string{id}); err != nil || len(changed) != 1 {
				t.Fatalf("purge: %v (%v)", changed, err)
			}
			if !r.analytics.has(id) || len(r.retractions(t)) != 1 {
				t.Fatal("expected the retraction to wait for a replica with analytics")
			}
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := openEventReplicas(t)
			id := r.recycled(t, 1)[0]
			scenario.run(t, r, id)
			r.finishRetractions(t)
			if r.analytics.has(id) {
				t.Fatalf("expected reads of analytics to show nothing of the purged event, got generations %v", r.analytics.liveGenerations(id))
			}
			assertTombstones(t, r.plain.db, []string{id})
			if backlog, err := r.plain.EventAnalyticsBacklog(ctx); err != nil || backlog.Unprojected != 0 {
				t.Fatalf("expected nothing left to project, got %d (%v)", backlog.Unprojected, err)
			}
		})
	}
}

// A worker whose insert landed but whose acknowledgement was lost keeps its
// claim; once the lease runs out another replica projects the event again and
// settles it. Analytics then holds two physical rows of the generation, which
// reads count once.
func TestPostgresRedeliveryAfterALostAcknowledgementCountsOnce(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.fixture.ingest(t, r.plain, "delivered twice")
	r.analytics.set(func(a *analyticsStore) { a.loseAcknowledgement = true })
	if _, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "replica-a", 10, time.Minute); !errors.Is(err, errAcknowledgementLost) {
		t.Fatalf("expected the first delivery to lose its acknowledgement, got %v", err)
	}
	r.analytics.set(func(a *analyticsStore) { a.loseAcknowledgement = false })
	if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "replica-b", 10, time.Minute); err != nil || drained != 0 {
		t.Fatalf("expected the claim to keep the event from another replica until its lease ends, drained %d (%v)", drained, err)
	}
	r.advance(t, time.Hour)
	if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "replica-b", 10, time.Minute); err != nil || drained != 1 {
		t.Fatalf("expected replica b to redeliver, drained %d (%v)", drained, err)
	}
	if rows := r.analytics.dataRows(id); rows != 2 {
		t.Fatalf("expected two physical rows of the redelivered generation, got %d", rows)
	}
	if live := r.analytics.liveGenerations(id); !slices.Equal(live, []int64{r.generation(t, id)}) {
		t.Fatalf("expected reads to see the event once, got generations %v", live)
	}
	if backlog, err := r.plain.EventAnalyticsBacklog(ctx); err != nil || backlog.Unprojected != 0 {
		t.Fatalf("expected the event settled, %d pending (%v)", backlog.Unprojected, err)
	}
}

// A retraction names a generation. A worker that claimed a retraction and
// stalled before running it, while another replica took it over and ended it,
// maintenance removed the tombstone and the agent replayed the event's id,
// retracts only the old generation when it resumes: the replayed event stays
// in analytics.
func TestPostgresStaleRetractionCannotReachAReplayedEvent(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	event := r.fixture.event("replayed")
	event.ID = "client-" + control.NewID("t")
	ingest := func() {
		if result, err := r.withAnalytics().IngestEventsBatch(ctx, []control.SecurityEvent{event}); err != nil || result.Accepted != 1 {
			t.Fatalf("ingest: %+v (%v)", result, err)
		}
	}
	ingest()
	id := control.ScopedBatchEventID(event.ApplicationID, event.EnvironmentID, event.AgentID, event.ID)
	first := r.generation(t, id)
	if _, err := r.plain.DeleteEvents(r.admin.In(ctx), []string{id}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.withoutAnalytics().PurgeEvents(r.admin.In(ctx), []string{id}); err != nil {
		t.Fatal(err)
	}

	staleWorker := r.withAnalytics()
	stale, err := staleWorker.claimEventRetractions(ctx, "worker:"+control.NewID("claim"), 10, time.Minute)
	if err != nil || len(stale.retractions) != 1 || stale.retractions[0].Generation != first {
		t.Fatalf("expected the stale worker to claim generation %d, got %+v (%v)", first, stale.retractions, err)
	}
	r.advance(t, time.Hour)
	if finished, err := r.withAnalytics().ProcessEventRetractions(ctx, "worker", 10, time.Minute); err != nil || finished != 1 {
		t.Fatalf("expected the takeover to end the retraction, ended %d (%v)", finished, err)
	}
	request := control.MaintenanceCleanupRequest{Before: time.Now().Add(time.Hour), IncludeEvents: true, Confirmation: "CLEAR_OPERATIONAL_DATA"}
	if _, err := r.plain.MaintenanceCleanup(r.admin.In(ctx), request); err != nil {
		t.Fatal(err)
	}
	if r.eventExists(t, id) {
		t.Fatal("expected maintenance to remove the tombstone once nothing is owed")
	}
	ingest()
	replayed := r.generation(t, id)
	if replayed == first {
		t.Fatal("expected the replay to be a new generation")
	}
	if finished, err := staleWorker.runEventRetractions(ctx, stale); err != nil || finished != 0 {
		t.Fatalf("expected the resumed stale worker to end nothing, ended %d (%v)", finished, err)
	}
	if live := r.analytics.liveGenerations(id); !slices.Equal(live, []int64{replayed}) {
		t.Fatalf("expected the replayed generation %d alone in analytics, got %v", replayed, live)
	}
}

// A run whose lease ran out cannot end, release or reschedule retractions a
// newer attempt holds, even one by the same worker id: the newer attempt's
// claim stays until it settles them itself.
func TestPostgresRetractionTakeoverKeepsTheNewerAttemptsClaim(t *testing.T) {
	ctx := t.Context()
	for _, outcome := range []struct {
		name     string
		oldFails bool
	}{{"the old attempt succeeds late", false}, {"the old attempt fails late", true}} {
		t.Run(outcome.name, func(t *testing.T) {
			r := openEventReplicas(t)
			id := r.deliveredRecycled(t, 1)[0]
			if _, err := r.withoutAnalytics().PurgeEvents(r.admin.In(ctx), []string{id}); err != nil {
				t.Fatal(err)
			}
			oldReached, oldRelease := r.analytics.holdNextRetraction()
			old := inBackground(func() error {
				finished, err := r.withAnalytics().ProcessEventRetractions(ctx, "worker", 10, time.Minute)
				if finished != 0 {
					t.Errorf("expected the old attempt to end nothing, ended %d", finished)
				}
				return err
			})
			<-oldReached
			r.advance(t, time.Hour)
			newReached, newRelease := r.analytics.holdNextRetraction()
			newer := inBackground(func() error {
				finished, err := r.withAnalytics().ProcessEventRetractions(ctx, "worker", 10, time.Minute)
				if finished != 1 {
					t.Errorf("expected the newer attempt to end the retraction, ended %d", finished)
				}
				return err
			})
			<-newReached
			held := r.retractions(t)
			if len(held) != 1 || !held[0].claimedBy.Valid {
				t.Fatalf("expected the newer attempt to hold the retraction, got %+v", held)
			}
			if outcome.oldFails {
				r.analytics.set(func(a *analyticsStore) { a.retractErr = errAnalyticsDown })
			}
			close(oldRelease)
			err := old.wait(t)
			if outcome.oldFails != (err != nil) {
				t.Fatalf("expected the old attempt to report only its own failure, got %v", err)
			}
			if after := r.retractions(t); len(after) != 1 || after[0] != held[0] {
				t.Fatalf("expected the newer attempt's claim untouched, had %+v, now %+v", held, after)
			}
			r.analytics.set(func(a *analyticsStore) { a.retractErr = nil })
			close(newRelease)
			if err := newer.wait(t); err != nil {
				t.Fatal(err)
			}
			if pending := r.retractions(t); len(pending) != 0 || r.analytics.has(id) {
				t.Fatalf("expected the newer attempt to finish, left %+v", pending)
			}
		})
	}
}

// An event whose delivery reached analytics without leaving a marker (its
// acknowledgement was lost and its claim cleared, as replicas before the
// projection did) is retracted all the same: a purge retracts every purged
// generation, whatever the delivery markers say.
func TestPostgresPurgeRetractsAnEventWithoutDeliveryMarkers(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.recycled(t, 1)[0]
	if err := r.analytics.ProjectEvents(ctx, []control.ProjectedEvent{{Generation: r.generation(t, id), SecurityEvent: control.SecurityEvent{ID: id, Message: "landed unseen"}}}); err != nil {
		t.Fatal(err)
	}
	var markers bool
	if err := r.plain.db.QueryRowContext(ctx, `SELECT claimed_by IS NOT NULL OR projected_at IS NOT NULL OR delivered_to_clickhouse_at IS NOT NULL FROM event_ingest_outbox WHERE id = $1`, id).Scan(&markers); err != nil || markers {
		t.Fatalf("expected an event without delivery markers, got markers=%v (%v)", markers, err)
	}
	r.purge(t, id)
	if r.analytics.has(id) {
		t.Fatal("expected the purge to retract the unmarked delivery")
	}
	assertTombstones(t, r.plain.db, []string{id})
}

// Only a replica with analytics claims or ends retractions; one without leaves
// them pending, also across a restart, while the purge's other effects (the
// event hidden, its payload cleared) apply at once.
func TestPostgresReplicaWithoutAnalyticsLeavesRetractionsPending(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	ids := r.deliveredRecycled(t, 2)
	plain := r.withoutAnalytics()
	if changed, err := plain.PurgeEvents(r.admin.In(ctx), ids); err != nil || len(changed) != 2 {
		t.Fatalf("purge: %v (%v)", changed, err)
	}
	assertTombstones(t, r.plain.db, ids)
	pending := r.retractions(t)
	if len(pending) != 2 || pending[0].claimedBy.Valid || pending[1].claimedBy.Valid {
		t.Fatalf("expected two unclaimed retractions, got %+v", pending)
	}
	r.advance(t, time.Hour)
	if finished, err := r.withoutAnalytics().ProcessEventRetractions(ctx, "restarted-without-analytics", 10, time.Minute); err != nil || finished != 0 {
		t.Fatalf("expected a replica without analytics to leave them, finished %d (%v)", finished, err)
	}
	if r.analytics.retractionCount() != 0 || len(r.retractions(t)) != 2 {
		t.Fatal("expected the retractions untouched")
	}
	r.finishRetractions(t)
	for _, id := range ids {
		if r.analytics.has(id) {
			t.Fatalf("expected %s retracted by a replica with analytics", id)
		}
	}
}

// A failed retraction is retried with a delay that grows with each attempt and
// counts from the failure, across restarts and replicas that share only the
// database's clock, until analytics acknowledges it.
func TestPostgresRetractionRetriesUntilAcknowledged(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	id := r.deliveredRecycled(t, 1)[0]
	r.analytics.set(func(a *analyticsStore) { a.retractErr = errAnalyticsDown })
	reached, release := r.analytics.holdNextRetraction()
	purging := inBackground(func() error {
		_, err := r.withAnalytics().PurgeEvents(r.admin.In(ctx), []string{id})
		return err
	})
	<-reached
	failedAt := r.databaseNow(t)
	close(release)
	if err := purging.wait(t); err != nil {
		t.Fatalf("expected the purge to commit while analytics is down: %v", err)
	}
	pending := r.retractions(t)
	if len(pending) != 1 || pending[0].attempts != 1 || pending[0].claimedBy.Valid || pending[0].dueAt.Before(failedAt.Add(analyticsRetryStep)) {
		t.Fatalf("expected a released retraction due %s after the failure at %s, got %+v", analyticsRetryStep, failedAt, pending)
	}
	if finished, err := r.withAnalytics().ProcessEventRetractions(ctx, "second", 10, time.Minute); err != nil || finished != 0 {
		t.Fatalf("expected the retry to wait, finished %d (%v)", finished, err)
	}
	r.advance(t, analyticsRetryStep)
	if _, err := r.withAnalytics().ProcessEventRetractions(ctx, "second", 10, time.Minute); !errors.Is(err, errAnalyticsDown) {
		t.Fatalf("expected the second attempt to fail, got %v", err)
	}
	if pending := r.retractions(t); len(pending) != 1 || pending[0].attempts != 2 || !pending[0].dueAt.After(r.databaseNow(t).Add(analyticsRetryStep)) {
		t.Fatalf("expected the delay to grow to two steps, got %+v", pending)
	}
	r.analytics.set(func(a *analyticsStore) { a.retractErr = nil })
	r.advance(t, time.Hour)
	if finished, err := r.withAnalytics().ProcessEventRetractions(ctx, "third", 10, time.Minute); err != nil || finished != 1 {
		t.Fatalf("expected a third replica to end it, finished %d (%v)", finished, err)
	}
	if r.analytics.has(id) {
		t.Fatal("expected the event retracted")
	}
}

// A drain holds no Postgres transaction open while analytics answers, so a
// slow analytics server never holds Postgres locks.
func TestPostgresDrainHoldsNoTransactionDuringTheAnalyticsWrite(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	r.fixture.ingest(t, r.plain, "to drain")
	worker := r.named(t, "drainer", true)
	var openTransactions = -1
	r.analytics.set(func(a *analyticsStore) {
		a.beforeProject = func(context.Context) {
			if err := r.plain.db.QueryRowContext(ctx, `
				SELECT count(*) FROM pg_stat_activity WHERE application_name = 'drainer' AND state LIKE 'idle in transaction%'
			`).Scan(&openTransactions); err != nil {
				t.Error(err)
			}
		}
	})
	if drained, err := worker.DrainEventOutboxWithLease(ctx, "drainer", 10, time.Minute); err != nil || drained != 1 {
		t.Fatalf("drain: %d (%v)", drained, err)
	}
	if openTransactions != 0 {
		t.Fatalf("expected no open transaction of the drainer during the analytics write, saw %d", openTransactions)
	}
}

// An ingest delivers what it stored under a claim of its own. When analytics
// fails, the send was attempted and the event keeps that claim and its lease
// in Postgres, so neither the outbox worker nor another replica retries it
// before the lease ends; once it has, the worker delivers it.
func TestPostgresFailedInlineDeliveryKeepsItsClaimUntilTheLeaseEnds(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	r.analytics.set(func(a *analyticsStore) { a.projectErr = errAnalyticsDown })
	id := r.fixture.ingest(t, r.withAnalytics(), "inline failure")
	if r.analytics.projectionCount() != 1 {
		t.Fatalf("expected the ingest to attempt the delivery once, attempted %d", r.analytics.projectionCount())
	}
	var claimed bool
	var leaseLeft float64
	if err := r.plain.db.QueryRowContext(ctx, `
		SELECT claimed_by LIKE 'inline_%', EXTRACT(EPOCH FROM lease_until - clock_timestamp()) FROM event_ingest_outbox WHERE id = $1 AND projected_at IS NULL
	`, id).Scan(&claimed, &leaseLeft); err != nil {
		t.Fatal(err)
	}
	if !claimed || leaseLeft <= 0 || leaseLeft > inlineDeliveryLease.Seconds() {
		t.Fatalf("expected the inline claim kept with up to %s left, claimed=%v left=%.1fs", inlineDeliveryLease, claimed, leaseLeft)
	}
	r.analytics.set(func(a *analyticsStore) { a.projectErr = nil })
	if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker", 10, time.Minute); err != nil || drained != 0 {
		t.Fatalf("expected the claimed event left alone, drained %d (%v)", drained, err)
	}
	r.advance(t, inlineDeliveryLease)
	if drained, err := r.withAnalytics().DrainEventOutboxWithLease(ctx, "worker", 10, time.Minute); err != nil || drained != 1 || !r.analytics.has(id) {
		t.Fatalf("expected the worker to deliver it once the lease ended, drained %d (%v)", drained, err)
	}
}

// Completing a delivery settles only the events the claim still owns and says
// when another attempt holds some of them.
func TestPostgresDeliveryCompletionSettlesOnlyWhatTheClaimOwns(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	mine, theirs := r.fixture.ingest(t, r.plain, "mine"), r.fixture.ingest(t, r.plain, "theirs")
	if _, err := r.plain.db.ExecContext(ctx, `
		UPDATE event_ingest_outbox SET claimed_by = CASE WHEN id = $1 THEN 'mine' ELSE 'theirs' END, lease_until = clock_timestamp() + interval '1 minute'
		WHERE id = ANY($2::text[])`, mine, []string{mine, theirs}); err != nil {
		t.Fatal(err)
	}
	if err := r.plain.CompleteEventOutboxDelivery(ctx, "mine", []string{mine, theirs}); !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost, got %v", err)
	}
	var settled []string
	rows, err := r.plain.db.QueryContext(ctx, `SELECT id FROM event_ingest_outbox WHERE id = ANY($1::text[]) AND projected_at IS NOT NULL`, []string{mine, theirs})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		settled = append(settled, id)
	}
	if !slices.Equal(settled, []string{mine}) {
		t.Fatalf("expected only the owned event settled, got %v", settled)
	}
}

// Maintenance cleanup keeps a tombstone whose retraction is still owed, so the
// event's id cannot be accepted again while the retraction may still run; it
// removes the tombstone once the retraction has ended.
func TestPostgresCleanupKeepsTombstonesWithARetractionOwed(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	ids := r.recycled(t, 2)
	owed, free := ids[0], ids[1]
	if _, err := r.withoutAnalytics().PurgeEvents(r.admin.In(ctx), []string{owed}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.withAnalytics().PurgeEvents(r.admin.In(ctx), []string{free}); err != nil {
		t.Fatal(err)
	}
	request := control.MaintenanceCleanupRequest{Before: time.Now().Add(time.Hour), IncludeEvents: true, Confirmation: "CLEAR_OPERATIONAL_DATA"}
	if _, err := r.plain.MaintenanceCleanup(r.admin.In(ctx), request); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if !r.eventExists(t, owed) || r.eventExists(t, free) {
		t.Fatalf("expected only the tombstone with a retraction owed to stay: owed kept=%v free kept=%v", r.eventExists(t, owed), r.eventExists(t, free))
	}
	r.finishRetractions(t)
	if _, err := r.plain.MaintenanceCleanup(r.admin.In(ctx), request); err != nil {
		t.Fatal(err)
	}
	if r.eventExists(t, owed) {
		t.Fatal("expected the tombstone to go once its retraction ended")
	}
}

// Cleanup that reaches an event while a purge of it is still uncommitted waits
// for the purge and then sees the retraction it committed: the tombstone stays.
// The other events it selected it purges, each owing its own retraction.
func TestPostgresCleanupWaitingBehindAPurgeKeepsItsTombstone(t *testing.T) {
	ctx := t.Context()
	r := openEventReplicas(t)
	ids := r.recycled(t, 3)
	purging := beginEventLockHolder(t, r.plain.db)
	if purged, _, err := r.plain.markEventsPurged(ctx, purging.tx, ids[1:2], time.Now(), true); err != nil || len(purged) != 1 {
		t.Fatalf("purge: %v (%v)", purged, err)
	}
	cleaner := r.named(t, "cleaner", false)
	var report control.MaintenanceCleanupReport
	cleanup := inBackground(func() (err error) {
		report, err = cleaner.MaintenanceCleanup(r.admin.In(ctx), control.MaintenanceCleanupRequest{Before: time.Now().Add(time.Hour), IncludeEvents: true, Confirmation: "CLEAR_OPERATIONAL_DATA"})
		return err
	})
	awaitWaiting(t, r.plain.db, purging.pid, []string{"cleaner"}, cleanup)
	purging.commit(t)
	if err := cleanup.wait(t); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	owed := map[string]bool{}
	for _, pending := range r.retractions(t) {
		owed[pending.eventID] = true
	}
	for _, id := range ids {
		if _, purged := r.eventRow(t, id); !purged || !owed[id] {
			t.Fatalf("expected %s kept as a tombstone that owes its retraction: purged=%v owed=%v", id, purged, owed[id])
		}
	}
	if report.Counts["events"] != 2 {
		t.Fatalf("expected the report to count the two events cleanup purged, got %d", report.Counts["events"])
	}
}
