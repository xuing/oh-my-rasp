package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// A purge job deletes events from analytics at least twice: once at once, so
// the common case is immediate, and once at final_at, the later of the purge
// and every lease a delivery held on its events when they were purged, plus a
// margin. A delivery started under such a lease cannot land after the lease
// ends (see event_delivery.go), so a deletion that starts at final_at removes
// whatever late insert there was, and then the job clears the payload. The
// margin covers the clock difference between this database and the analytics
// server.
const (
	eventPurgeMargin        = 30 * time.Second
	eventPurgeRetryStep     = 30 * time.Second
	eventPurgeMaxRetryDelay = 10 * time.Minute
	// eventPurgeLease is how long the purge that queued a job holds it to run
	// it once right after commit.
	eventPurgeLease = 60 * time.Second
)

// eventPurge is a queued purge: the events it must remove from analytics.
type eventPurge struct {
	id       string
	eventIDs []string
	finalAt  time.Time
	attempts int
	// claim is the token of the run that holds the job.
	claim string
}

// queueEventPurge queues the analytics deletion of events, which the caller has
// marked purged and holds locked. final_at is computed here, under those
// locks, from the leases the events hold now: no delivery can take a longer
// one while the locks are held, and purged events are never claimed again.
// A replica with analytics holds the job to run it after commit; any other
// leaves it for one that has.
func (s *Store) queueEventPurge(ctx context.Context, tx *sql.Tx, eventIDs []string) (*eventPurge, error) {
	job := &eventPurge{id: control.NewID("prg"), eventIDs: eventIDs}
	var claim any
	if s.analytics != nil {
		job.claim = control.NewID("claim")
		claim = job.claim
	}
	err := tx.QueryRowContext(ctx, `
		INSERT INTO event_purges (id, event_ids, due_at, final_at, claimed_by, lease_until)
		SELECT $1, $2::text[], clock_timestamp(),
			GREATEST(clock_timestamp(), COALESCE(max(e.lease_until), clock_timestamp())) + make_interval(secs => $3::float8),
			$4::text, CASE WHEN $4::text IS NULL THEN NULL ELSE clock_timestamp() + make_interval(secs => $5::float8) END
		FROM event_ingest_outbox e WHERE e.id = ANY($2::text[])
		RETURNING final_at
	`, job.id, job.eventIDs, eventPurgeMargin.Seconds(), claim, eventPurgeLease.Seconds()).Scan(&job.finalAt)
	return job, err
}

// ProcessEventPurges runs up to limit purge jobs that are due and returns how
// many finished. It backs the event outbox worker. A replica without
// analytics claims nothing and removes nothing: the jobs wait for one that has
// it. Jobs are claimed one at a time, each under a token of its own, so a job
// is never held longer than the run on it.
func (s *Store) ProcessEventPurges(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	if s.analytics == nil {
		return 0, nil
	}
	finished := 0
	var errs []error
	for range limit {
		job, err := s.claimEventPurge(ctx, workerID+":"+control.NewID("claim"), leaseTTL)
		if err != nil {
			errs = append(errs, err)
			break
		}
		if job == nil {
			break
		}
		done, err := s.runEventPurge(ctx, *job, leaseTTL)
		if done {
			finished++
		}
		errs = append(errs, err)
	}
	return finished, errors.Join(errs...)
}

// claimEventPurge claims the job that has been due the longest, nil if none.
func (s *Store) claimEventPurge(ctx context.Context, claim string, leaseTTL time.Duration) (*eventPurge, error) {
	var job eventPurge
	var eventIDs string
	err := s.db.QueryRowContext(ctx, `
		WITH due AS (
			SELECT id FROM event_purges
			WHERE due_at <= clock_timestamp() AND (lease_until IS NULL OR lease_until <= clock_timestamp())
			ORDER BY due_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE event_purges p SET claimed_by = $1, lease_until = clock_timestamp() + make_interval(secs => $2::float8)
		FROM due
		WHERE p.id = due.id
		RETURNING p.id, to_json(p.event_ids)::text, p.final_at, p.attempts
	`, claim, leaseTTL.Seconds()).Scan(&job.id, &eventIDs, &job.finalAt, &job.attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	job.claim = claim
	return &job, json.Unmarshal([]byte(eventIDs), &job.eventIDs)
}

// runEventPurge deletes the job's events from analytics, giving up on a
// deletion after timeout (the lease the job is held for). A deletion that
// started at or after final_at has removed every late insert, so the job then
// clears the stored payload, which leaves tombstones, and ends; an earlier
// deletion makes the job due again at final_at. It reports whether the job
// ended, and fails with control.ErrLeaseLost if another run has taken the
// job over.
func (s *Store) runEventPurge(ctx context.Context, job eventPurge, timeout time.Duration) (bool, error) {
	var started time.Time
	if err := s.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&started); err != nil {
		return false, err
	}
	deleteCtx, cancel := context.WithTimeout(ctx, timeout)
	err := s.analytics.DeleteEvents(deleteCtx, job.eventIDs)
	cancel()
	if err != nil {
		delay := min(time.Duration(job.attempts+1)*eventPurgeRetryStep, eventPurgeMaxRetryDelay)
		return false, errors.Join(err, s.rescheduleEventPurge(ctx, job, nil, delay, job.attempts+1))
	}
	if started.Before(job.finalAt) {
		return false, s.rescheduleEventPurge(ctx, job, &job.finalAt, 0, 0)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer rollback(tx)
	ended, err := tx.ExecContext(ctx, `DELETE FROM event_purges WHERE id = $1 AND claimed_by = $2`, job.id, job.claim)
	if err != nil {
		return false, err
	}
	if count, err := ended.RowsAffected(); err != nil || count != 1 {
		return false, errors.Join(err, control.ErrLeaseLost)
	}
	if err := clearPurgedPayload(ctx, tx, job.eventIDs); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// rescheduleEventPurge releases the job's claim and makes it due at dueAt, or
// after delay from the database's clock now when dueAt is nil, so a retry
// counts from the moment its attempt failed, not from when it began. It fails
// with control.ErrLeaseLost if the claim is no longer the job's.
func (s *Store) rescheduleEventPurge(ctx context.Context, job eventPurge, dueAt *time.Time, delay time.Duration, attempts int) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE event_purges
		SET claimed_by = NULL, lease_until = NULL, attempts = $4,
			due_at = COALESCE($3::timestamptz, clock_timestamp() + make_interval(secs => $5::float8))
		WHERE id = $1 AND claimed_by = $2
	`, job.id, job.claim, dueAt, attempts, delay.Seconds())
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(err, control.ErrLeaseLost)
	}
	return nil
}

// clearPurgedPayload empties what purged events reported and keeps the rows:
// their ids keep deduplicating replayed batches. The rows are locked in id
// order, as every writer of several events does.
func clearPurgedPayload(ctx context.Context, q queryer, eventIDs []string) error {
	_, err := q.ExecContext(ctx, `
		WITH locked AS (
			SELECT id FROM event_ingest_outbox WHERE id = ANY($1::text[]) ORDER BY id COLLATE "C" FOR UPDATE
		)
		UPDATE event_ingest_outbox e
		SET message = '', attributes = '{}'::jsonb, hook = '', algorithm = '', severity = '', reported_severity = NULL,
			policy_id = NULL, policy_version = 0
		FROM locked
		WHERE e.id = locked.id AND e.purged_at IS NOT NULL
	`, eventIDs)
	return err
}
