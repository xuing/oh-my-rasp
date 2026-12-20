package postgres

import (
	"context"
	"database/sql"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// A purge owes analytics the retraction of each purged generation (see
// migration 040). Retracting is idempotent and outranks the delivery it may
// race, so a retraction is simply retried until analytics acknowledges it, in
// the parts and with the delays writeInParts gives every analytics write.
// Claims only spread the work, as delivery claims do.
//
// eventRetractionLease is how long the purge that queued retractions holds
// them to run them once right after commit.
const eventRetractionLease = 60 * time.Second

// heldRetraction is a retraction a run holds, with the number of times it
// failed alone.
type heldRetraction struct {
	control.EventRetraction
	attempts int
}

// claimedRetractions are retractions one attempt holds under its token.
type claimedRetractions struct {
	claim       string
	retractions []heldRetraction
}

func generationsOf(retractions []heldRetraction) []int64 {
	generations := make([]int64, len(retractions))
	for i, r := range retractions {
		generations[i] = r.Generation
	}
	return generations
}

// markEventsPurged purges the events among eventIDs, in one statement: it
// marks them, clears what they reported (the rows stay so their ids keep
// deduplicating replayed batches), removes the alert deliveries they fired,
// and queues the retraction of their generations, whatever their delivery
// markers say, since an earlier delivery may have landed without its
// acknowledgement. It returns the purged ids in request order. Its callers are
// console changes, so no worker writes the events or deliveries meanwhile.
//
// A user's purge (fromRecycleBin) takes only events in the recycle bin, and a
// replica with analytics claims their retractions to run them right after
// commit; any other leaves them for one that has analytics. A cleanup takes
// any event it selected that is not purged yet, takes it out of the recycle
// bin's and the browser's view, and leaves every retraction to the worker.
func (s *Store) markEventsPurged(ctx context.Context, tx *sql.Tx, eventIDs []string, now time.Time, fromRecycleBin bool) ([]string, claimedRetractions, error) {
	var held claimedRetractions
	var claim any
	if s.analytics != nil && fromRecycleBin {
		held.claim = control.NewID("claim")
		claim = held.claim
	}
	rows, err := tx.QueryContext(ctx, `
		WITH purged AS (
			UPDATE event_ingest_outbox e
			SET purged_at = $2, deleted_at = COALESCE(e.deleted_at, $2), message = '', attributes = '{}'::jsonb, hook = '', algorithm = '',
				severity = '', reported_severity = NULL, policy_id = NULL, policy_version = 0
			WHERE e.id = ANY($1::text[]) AND e.purged_at IS NULL AND (e.deleted_at IS NOT NULL OR NOT $5::bool)
			RETURNING e.generation, e.id, e.type, e.application_id, e.environment_id, e.occurred_at
		), fired AS (
			DELETE FROM alert_deliveries d USING purged WHERE d.event_id = purged.id
		)
		INSERT INTO event_retractions (generation, event_id, type, application_id, environment_id, occurred_at, due_at, claimed_by, lease_until)
		SELECT generation, id, type, application_id, environment_id, occurred_at, clock_timestamp(), $3::text,
			CASE WHEN $3::text IS NULL THEN NULL ELSE clock_timestamp() + make_interval(secs => $4::float8) END
		FROM purged
		RETURNING generation, event_id, type, application_id, environment_id, occurred_at
	`, eventIDs, now, claim, eventRetractionLease.Seconds(), fromRecycleBin)
	if err != nil {
		return nil, held, err
	}
	defer rows.Close()
	marked := map[string]bool{}
	for rows.Next() {
		r, err := scanRetraction(rows)
		if err != nil {
			return nil, held, err
		}
		marked[r.ID] = true
		held.retractions = append(held.retractions, heldRetraction{EventRetraction: r})
	}
	if err := rows.Err(); err != nil {
		return nil, held, err
	}
	purged := []string{}
	for _, id := range eventIDs {
		if marked[id] {
			purged = append(purged, id)
			delete(marked, id)
		}
	}
	return purged, held, nil
}

// ProcessEventRetractions runs up to limit retractions that are due and
// returns how many finished. It backs the event outbox worker. A replica
// without analytics claims nothing: the retractions wait for one that has it.
func (s *Store) ProcessEventRetractions(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	if s.analytics == nil {
		return 0, nil
	}
	held, err := s.claimEventRetractions(ctx, workerID+":"+control.NewID("claim"), limit, leaseTTL)
	if err != nil || len(held.retractions) == 0 {
		return 0, err
	}
	return s.runEventRetractions(ctx, held)
}

// claimEventRetractions claims up to limit due retractions, oldest first.
func (s *Store) claimEventRetractions(ctx context.Context, claim string, limit int, leaseTTL time.Duration) (claimedRetractions, error) {
	return within(ctx, s, eventRetractionJob, func(ctx context.Context, tx *sql.Tx) (claimedRetractions, error) {
		held := claimedRetractions{claim: claim}
		rows, err := tx.QueryContext(ctx, `
			WITH due AS (
				SELECT generation FROM event_retractions
				WHERE due_at <= clock_timestamp() AND (lease_until IS NULL OR lease_until <= clock_timestamp())
				ORDER BY due_at, generation
				LIMIT $3
				FOR UPDATE SKIP LOCKED
			)
			UPDATE event_retractions r SET claimed_by = $1, lease_until = clock_timestamp() + make_interval(secs => $2::float8)
			FROM due
			WHERE r.generation = due.generation
			RETURNING r.generation, r.event_id, r.type, r.application_id, r.environment_id, r.occurred_at, r.attempts
		`, claim, leaseTTL.Seconds(), max(limit, 1))
		if err != nil {
			return held, err
		}
		defer rows.Close()
		for rows.Next() {
			var r heldRetraction
			if err := rows.Scan(&r.Generation, &r.ID, &r.Type, &r.ApplicationID, &r.EnvironmentID, &r.OccurredAt, &r.attempts); err != nil {
				return held, err
			}
			r.OccurredAt = r.OccurredAt.UTC()
			held.retractions = append(held.retractions, r)
		}
		return held, rows.Err()
	})
}

// runEventRetractions retracts the held generations from analytics and ends
// the retractions this attempt still holds, returning how many it ended. A
// retraction that fails alone is due again after a delay that grows with each
// such failure and counts from it; the others wait for their lease.
// Retractions another attempt has taken over are left to it: retracting twice
// changes nothing.
func (s *Store) runEventRetractions(ctx context.Context, held claimedRetractions) (int, error) {
	ended := 0
	_, err := writeInParts(held.retractions, analyticsWrite[heldRetraction]{
		occurredAt:   func(r heldRetraction) time.Time { return r.OccurredAt },
		failedBefore: func(r heldRetraction) bool { return r.attempts > 0 },
		write: func(part []heldRetraction) error {
			retractions := make([]control.EventRetraction, len(part))
			for i, r := range part {
				retractions[i] = r.EventRetraction
			}
			return s.analytics.RetractEvents(ctx, retractions)
		},
		settle: func(part []heldRetraction) error {
			count, err := within(ctx, s, eventRetractionJob, func(ctx context.Context, tx *sql.Tx) (int64, error) {
				result, err := tx.ExecContext(ctx, `DELETE FROM event_retractions WHERE generation = ANY($1::bigint[]) AND claimed_by = $2`, generationsOf(part), held.claim)
				if err != nil {
					return 0, err
				}
				return result.RowsAffected()
			})
			ended += int(count)
			return err
		},
		fail: func(r heldRetraction) error {
			return s.transact(ctx, eventRetractionJob, func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `
					UPDATE event_retractions
					SET claimed_by = NULL, lease_until = NULL, attempts = attempts + 1,
						due_at = clock_timestamp() + make_interval(secs => $3::float8)
					WHERE generation = $1 AND claimed_by = $2
				`, r.Generation, held.claim, analyticsRetryDelay(r.attempts+1).Seconds())
				return err
			})
		},
	})
	return ended, err
}

func scanRetraction(rows *sql.Rows) (control.EventRetraction, error) {
	var r control.EventRetraction
	if err := rows.Scan(&r.Generation, &r.ID, &r.Type, &r.ApplicationID, &r.EnvironmentID, &r.OccurredAt); err != nil {
		return control.EventRetraction{}, err
	}
	r.OccurredAt = r.OccurredAt.UTC()
	return r, nil
}

// EventAnalyticsBacklog counts the analytics work this store still owes, in
// one snapshot.
func (s *Store) EventAnalyticsBacklog(ctx context.Context) (control.EventAnalyticsBacklog, error) {
	var backlog control.EventAnalyticsBacklog
	err := s.one().QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM event_ingest_outbox WHERE projected_at IS NULL AND purged_at IS NULL),
			(SELECT COUNT(*) FROM event_ingest_outbox WHERE projected_at IS NULL AND purged_at IS NULL AND projection_attempts >= $1),
			(SELECT COUNT(*) FROM event_retractions),
			(SELECT COUNT(*) FROM event_retractions WHERE attempts >= $1)
	`, analyticsQuarantineAttempts).Scan(&backlog.Unprojected, &backlog.QuarantinedProjections, &backlog.OutstandingRetractions, &backlog.QuarantinedRetractions)
	return backlog, err
}
