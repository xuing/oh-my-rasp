package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// A purge owes analytics the retraction of each purged generation (see
// migration 040). Retracting is idempotent and outranks the delivery it may
// race, so a retraction is simply retried until analytics acknowledges it.
// Claims only spread the work, as delivery claims do.
const (
	eventRetractionRetryStep     = 30 * time.Second
	eventRetractionMaxRetryDelay = 10 * time.Minute
	// eventRetractionLease is how long the purge that queued retractions holds
	// them to run them once right after commit.
	eventRetractionLease = 60 * time.Second
)

// claimedRetractions are retractions one attempt holds under its token.
type claimedRetractions struct {
	claim       string
	retractions []control.EventRetraction
}

func (c claimedRetractions) generations() []int64 {
	generations := make([]int64, len(c.retractions))
	for i, r := range c.retractions {
		generations[i] = r.Generation
	}
	return generations
}

// markEventsPurged purges the events among eventIDs that are in the recycle
// bin, in one statement: it marks them, clears what they reported (the rows
// stay so their ids keep deduplicating replayed batches) and queues the
// retraction of their generations, whatever their delivery markers say, since
// an earlier delivery may have landed without its acknowledgement. It returns
// the purged ids in request order. A replica with analytics claims the
// retractions to run them right after commit; any other leaves them for one
// that has analytics. The caller holds the events' locks.
func (s *Store) markEventsPurged(ctx context.Context, tx *sql.Tx, eventIDs []string, now time.Time) ([]string, claimedRetractions, error) {
	var held claimedRetractions
	var claim any
	if s.analytics != nil {
		held.claim = control.NewID("claim")
		claim = held.claim
	}
	rows, err := tx.QueryContext(ctx, `
		WITH purged AS (
			UPDATE event_ingest_outbox e
			SET purged_at = $2, message = '', attributes = '{}'::jsonb, hook = '', algorithm = '', severity = '',
				reported_severity = NULL, policy_id = NULL, policy_version = 0
			WHERE e.id = ANY($1::text[]) AND e.deleted_at IS NOT NULL AND e.purged_at IS NULL
			RETURNING e.generation, e.id, e.type, e.application_id, e.environment_id, e.occurred_at
		)
		INSERT INTO event_retractions (generation, event_id, type, application_id, environment_id, occurred_at, due_at, claimed_by, lease_until)
		SELECT generation, id, type, application_id, environment_id, occurred_at, clock_timestamp(), $3::text,
			CASE WHEN $3::text IS NULL THEN NULL ELSE clock_timestamp() + make_interval(secs => $4::float8) END
		FROM purged
		RETURNING generation, event_id, type, application_id, environment_id, occurred_at
	`, eventIDs, now, claim, eventRetractionLease.Seconds())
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
		held.retractions = append(held.retractions, r)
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
	held := claimedRetractions{claim: claim}
	rows, err := s.db.QueryContext(ctx, `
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
		RETURNING r.generation, r.event_id, r.type, r.application_id, r.environment_id, r.occurred_at
	`, claim, leaseTTL.Seconds(), max(limit, 1))
	if err != nil {
		return held, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanRetraction(rows)
		if err != nil {
			return held, err
		}
		held.retractions = append(held.retractions, r)
	}
	return held, rows.Err()
}

// runEventRetractions retracts the held generations from analytics and ends
// the retractions this attempt still holds, returning how many it ended. A
// failure makes them due again after a delay that grows with each attempt and
// counts from the failure. Retractions another attempt has taken over are
// left to it: retracting twice changes nothing.
func (s *Store) runEventRetractions(ctx context.Context, held claimedRetractions) (int, error) {
	if err := s.analytics.RetractEvents(ctx, held.retractions); err != nil {
		_, rescheduleErr := s.db.ExecContext(ctx, `
			UPDATE event_retractions
			SET claimed_by = NULL, lease_until = NULL, attempts = attempts + 1,
				due_at = clock_timestamp() + LEAST(make_interval(secs => $3::float8) * (attempts + 1), make_interval(secs => $4::float8))
			WHERE generation = ANY($1::bigint[]) AND claimed_by = $2
		`, held.generations(), held.claim, eventRetractionRetryStep.Seconds(), eventRetractionMaxRetryDelay.Seconds())
		return 0, errors.Join(err, rescheduleErr)
	}
	ended, err := s.db.ExecContext(ctx, `DELETE FROM event_retractions WHERE generation = ANY($1::bigint[]) AND claimed_by = $2`, held.generations(), held.claim)
	if err != nil {
		return 0, err
	}
	count, err := ended.RowsAffected()
	return int(count), err
}

func scanRetraction(rows *sql.Rows) (control.EventRetraction, error) {
	var r control.EventRetraction
	if err := rows.Scan(&r.Generation, &r.ID, &r.Type, &r.ApplicationID, &r.EnvironmentID, &r.OccurredAt); err != nil {
		return control.EventRetraction{}, err
	}
	r.OccurredAt = r.OccurredAt.UTC()
	return r, nil
}
