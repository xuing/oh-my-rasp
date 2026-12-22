package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// Analytics is a projection of event_ingest_outbox, the record, and converges
// to it a month at a time (see migration project_events_by_month):
//
//   - Every write that changes what the projection reads bumps the
//     generation of the months it touched, in its own transaction
//     (touchEventMonths).
//   - The reconciler, one at a time across replicas (alone), rebuilds each month
//     whose generation differs from the one analytics was last rebuilt from:
//     it reads the month's generation and its unpurged events in one
//     snapshot, has analytics replace the month with them, and only then
//     records that generation as projected. A write committed meanwhile
//     bumped the generation past it, so the month stays due.
//
// Analytics holds no event content (control.ProjectedEvent), so a purge is
// done once Postgres commits it, and its counts leave analytics with the next
// rebuild of the month.
//
// What analytics holds without a record to be rebuilt from, the rule
// overhead rollups, leaves it the same way: a cleanup records an analytics
// cleanup in the transaction that commits it (analytics_cleanups), and the
// reconciler applies it before it rebuilds months, then deletes it.

// eventProjectionLockClass is the advisory lock class a reconciler holds for
// a pass (see alone).
const eventProjectionLockClass = 0x6f6d70

// touchEventMonths bumps the generation of the months the events at times
// occur in. A writer calls it last before commit, so it holds the months'
// rows only for the commit, and takes them in order, so writers of the same
// months queue instead of deadlocking.
func touchEventMonths(ctx context.Context, tx *sql.Tx, times []control.EventTime) error {
	if len(times) == 0 {
		return nil
	}
	months := make([]time.Time, 0, len(times))
	for _, at := range times {
		months = append(months, at.Month().Start())
	}
	slices.SortFunc(months, time.Time.Compare)
	months = slices.CompactFunc(months, time.Time.Equal)
	_, err := tx.ExecContext(ctx, `
		INSERT INTO event_months AS m (month)
		SELECT month FROM unnest($1::date[]) AS month ORDER BY month
		ON CONFLICT (month) DO UPDATE SET generation = m.generation + 1
	`, months)
	return err
}

// ReconcileEventProjection rebuilds every month analytics does not hold as
// Postgres has it, newest first, and returns how many it rebuilt. Only one
// replica reconciles at a time; on the others it returns at once. A month
// whose rebuild fails stays due, and the pass goes on with the next.
func (s *Store) ReconcileEventProjection(ctx context.Context) (int, error) {
	if s.analytics == nil {
		return 0, nil
	}
	rebuilt := 0
	_, err := s.alone(ctx, eventProjectionLockClass, func() error {
		var errs []error
		if err := s.applyAnalyticsCleanups(ctx); err != nil {
			errs = append(errs, fmt.Errorf("analytics cleanup: %w", err))
		}
		months, err := s.unprojectedEventMonths(ctx)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		for _, month := range months {
			if err := s.rebuildEventMonth(ctx, month); err != nil {
				errs = append(errs, fmt.Errorf("rebuild %s: %w", month, err))
				if ctx.Err() != nil {
					break
				}
				continue
			}
			rebuilt++
		}
		return errors.Join(errs...)
	})
	return rebuilt, err
}

// applyAnalyticsCleanups applies every analytics cleanup owed, oldest first,
// and deletes each once analytics has applied it. One applied again, after a
// pass that failed to delete it, takes out nothing more.
func (s *Store) applyAnalyticsCleanups(ctx context.Context) error {
	owed, err := s.owedAnalyticsCleanups(ctx)
	if err != nil {
		return err
	}
	for _, cleanup := range owed {
		if err := s.analytics.CleanUp(ctx, cleanup.AnalyticsCleanup); err != nil {
			return err
		}
		if err := s.transact(ctx, eventProjectionJob, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM analytics_cleanups WHERE id = $1`, cleanup.id)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// owedAnalyticsCleanup is an analytics cleanup committed and not yet applied.
type owedAnalyticsCleanup struct {
	id int64
	control.AnalyticsCleanup
}

func (s *Store) owedAnalyticsCleanups(ctx context.Context) ([]owedAnalyticsCleanup, error) {
	rows, err := s.one().QueryContext(ctx, `SELECT id, before, COALESCE(application_id, '') FROM analytics_cleanups ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var owed []owedAnalyticsCleanup
	for rows.Next() {
		var cleanup owedAnalyticsCleanup
		if err := rows.Scan(&cleanup.id, &cleanup.Before, &cleanup.ApplicationID); err != nil {
			return nil, err
		}
		owed = append(owed, cleanup)
	}
	return owed, rows.Err()
}

func (s *Store) unprojectedEventMonths(ctx context.Context) ([]control.EventMonth, error) {
	rows, err := s.one().QueryContext(ctx, `SELECT month FROM event_months WHERE generation <> projected_generation ORDER BY month DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var months []control.EventMonth
	for rows.Next() {
		var month control.EventMonth
		if err := rows.Scan(&month); err != nil {
			return nil, err
		}
		months = append(months, month)
	}
	return months, rows.Err()
}

// UnprojectedEventMonths counts the months analytics does not hold as
// Postgres has it: zero once the projection has converged.
func (s *Store) UnprojectedEventMonths(ctx context.Context) (int, error) {
	var count int
	err := s.one().QueryRowContext(ctx, `SELECT COUNT(*) FROM event_months WHERE generation <> projected_generation`).Scan(&count)
	return count, err
}

// rebuildEventMonth replaces month in analytics with the month's unpurged
// events as one snapshot holds them, then records the snapshot's generation.
func (s *Store) rebuildEventMonth(ctx context.Context, month control.EventMonth) error {
	generation, err := within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (int64, error) {
		var generation int64
		if err := tx.QueryRowContext(ctx, `SELECT generation FROM event_months WHERE month = $1`, month).Scan(&generation); err != nil {
			return 0, err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT e.type, e.application_id, e.environment_id, e.agent_id, COALESCE(e.policy_id, ''), e.policy_version, e.hook, e.occurred_at,
				(SELECT COALESCE(jsonb_object_agg(k, e.attributes->k), '{}'::jsonb) FROM unnest($3::text[]) AS k WHERE e.attributes ? k)::text
			FROM event_ingest_outbox e
			WHERE e.occurred_at >= $1 AND e.occurred_at < $2 AND e.purged_at IS NULL
		`, month.Start(), month.End(), control.EventMeasureAttributes())
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		events := func(yield func(control.ProjectedEvent, error) bool) {
			for rows.Next() {
				var event control.ProjectedEvent
				var measured string
				if err := rows.Scan(&event.Type, &event.ApplicationID, &event.EnvironmentID, &event.AgentID, &event.PolicyID, &event.PolicyVersion,
					&event.Hook, &event.OccurredAt, &measured); err != nil {
					yield(control.ProjectedEvent{}, err)
					return
				}
				var attributes map[string]any
				if err := json.Unmarshal([]byte(measured), &attributes); err != nil {
					yield(control.ProjectedEvent{}, err)
					return
				}
				event.EventMeasures = control.EventMeasuresOf(attributes)
				if !yield(event, nil) {
					return
				}
			}
			if err := rows.Err(); err != nil {
				yield(control.ProjectedEvent{}, err)
			}
		}
		return generation, s.analytics.ReplaceEventMonth(ctx, month, events)
	})
	if err != nil {
		return err
	}
	return s.transact(ctx, eventProjectionJob, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE event_months SET projected_generation = $2 WHERE month = $1 AND projected_generation <> $2
		`, month, generation)
		return err
	})
}
