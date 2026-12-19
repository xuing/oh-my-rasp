package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// Every analytics delivery of events runs under analyticsDeliveryDeadline, so
// a delivery that claimed an event before it was purged lands within that
// long of the purge or not at all. A purge deletes its events from analytics
// again once eventPurgeHorizon has passed, which removes such a late insert;
// the margin covers a ClickHouse server finishing an insert whose client has
// already given up.
const (
	analyticsDeliveryDeadline = 60 * time.Second
	eventPurgeHorizon         = analyticsDeliveryDeadline + 30*time.Second
	eventPurgeRetryStep       = 30 * time.Second
	eventPurgeMaxRetryDelay   = 10 * time.Minute
)

// eventPurge is a queued purge: the events it marked and when.
type eventPurge struct {
	id       string
	eventIDs []string
	purgedAt time.Time
	attempts int
}

// ProcessEventPurges runs up to limit purge jobs that are due and returns how
// many finished. It backs the event outbox worker.
func (s *Store) ProcessEventPurges(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	jobs, err := s.claimEventPurges(ctx, workerID, limit, leaseTTL)
	if err != nil {
		return 0, err
	}
	finished := 0
	var errs []error
	for _, job := range jobs {
		done, err := s.runEventPurge(ctx, workerID, job, leaseTTL)
		if done {
			finished++
		}
		errs = append(errs, err)
	}
	return finished, errors.Join(errs...)
}

func (s *Store) claimEventPurges(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) ([]eventPurge, error) {
	now := s.now().UTC()
	rows, err := s.db.QueryContext(ctx, `
		WITH due AS (
			SELECT id FROM event_purges
			WHERE due_at <= $1 AND (lease_until IS NULL OR lease_until <= $1)
			ORDER BY due_at, id
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE event_purges p SET claimed_by = $3, lease_until = $4
		FROM due
		WHERE p.id = due.id
		RETURNING p.id, to_json(p.event_ids)::text, p.purged_at, p.attempts
	`, now, limit, workerID, now.Add(leaseTTL))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []eventPurge
	for rows.Next() {
		var job eventPurge
		var eventIDs string
		if err := rows.Scan(&job.id, &eventIDs, &job.purgedAt, &job.attempts); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(eventIDs), &job.eventIDs); err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

// runEventPurge deletes the job's events from analytics. A deletion that
// started after the horizon has removed every late insert, so the job then
// clears the stored payload, which leaves tombstones, and ends; an earlier
// deletion reschedules the job at the horizon. It reports whether the job
// ended. workerID must hold the job's claim.
func (s *Store) runEventPurge(ctx context.Context, workerID string, job eventPurge, timeout time.Duration) (bool, error) {
	started := s.now().UTC()
	if deleter, ok := s.analytics.(EventDeletionAnalytics); ok {
		deleteCtx, cancel := context.WithTimeout(ctx, timeout)
		err := deleter.DeleteEvents(deleteCtx, job.eventIDs)
		cancel()
		if err != nil {
			retryAt := started.Add(min(time.Duration(job.attempts+1)*eventPurgeRetryStep, eventPurgeMaxRetryDelay))
			return false, errors.Join(err, s.rescheduleEventPurge(ctx, workerID, job.id, retryAt, job.attempts+1))
		}
	}
	if horizon := job.purgedAt.Add(eventPurgeHorizon); started.Before(horizon) {
		return false, s.rescheduleEventPurge(ctx, workerID, job.id, horizon, 0)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer rollback(tx)
	if err := clearPurgedPayload(ctx, tx, job.eventIDs); err != nil {
		return false, err
	}
	ended, err := tx.ExecContext(ctx, `DELETE FROM event_purges WHERE id = $1 AND claimed_by = $2`, job.id, workerID)
	if err != nil {
		return false, err
	}
	if count, err := ended.RowsAffected(); err != nil || count != 1 {
		return false, errors.Join(err, control.ErrLeaseLost)
	}
	return true, tx.Commit()
}

// rescheduleEventPurge releases the claim on a job and makes it due again.
func (s *Store) rescheduleEventPurge(ctx context.Context, workerID string, jobID string, dueAt time.Time, attempts int) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE event_purges SET claimed_by = NULL, lease_until = NULL, due_at = $3, attempts = $4
		WHERE id = $1 AND claimed_by = $2
	`, jobID, workerID, dueAt, attempts)
	return err
}

// clearPurgedPayload empties what purged events reported and keeps the rows:
// their ids keep deduplicating replayed batches.
func clearPurgedPayload(ctx context.Context, q queryer, eventIDs []string) error {
	_, err := q.ExecContext(ctx, `
		UPDATE event_ingest_outbox
		SET message = '', attributes = '{}'::jsonb, hook = '', algorithm = '', severity = '', policy_id = NULL, policy_version = 0
		WHERE id = ANY($1::text[]) AND purged_at IS NOT NULL
	`, eventIDs)
	return err
}
