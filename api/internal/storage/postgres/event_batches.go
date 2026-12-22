package postgres

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *Store) DeleteEvents(ctx context.Context, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, control.AuditEventDelete, eventIDs, func(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
		deleter := callerActor(ctx)
		return updateEvents(ctx, tx, eventIDs, `deleted_at = $2, deleted_by = $3, deleted_by_email = $4, deleted_by_name = $5`,
			`e.deleted_at IS NULL`, now, deleter.ID, deleter.Email, deleter.Name)
	})
}

func (s *Store) RestoreEvents(ctx context.Context, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, control.AuditEventRestore, eventIDs, func(ctx context.Context, tx *sql.Tx, _ time.Time) ([]string, error) {
		return updateEvents(ctx, tx, eventIDs, `deleted_at = NULL, deleted_by = NULL, deleted_by_email = NULL, deleted_by_name = NULL`,
			`e.deleted_at IS NOT NULL AND e.purged_at IS NULL`)
	})
}

// PurgeEvents purges events in the recycle bin, which hides them from every
// read at once (see purgeEvents). Analytics never held their content, and
// drops them from its counts when it rebuilds their months.
func (s *Store) PurgeEvents(ctx context.Context, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, control.AuditEventPurge, eventIDs, func(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
		return purgeEvents(ctx, tx, eventIDs, now)
	})
}

// purgeEvents purges the events among eventIDs that are in the recycle bin
// and in the caller's scope, in one statement: it marks them, clears what they
// reported (the rows stay so their ids keep deduplicating replayed batches)
// and removes the alert deliveries they fired; then it bumps their months. It
// returns the purged ids in request order. It runs inside a console change,
// which holds the installation lock exclusively, so nothing else writes these
// events or their deliveries meanwhile.
func purgeEvents(ctx context.Context, tx *sql.Tx, eventIDs []string, now time.Time) ([]string, error) {
	where, args := tenancy.FromContext(ctx).PostgreSQL("e.application_id",
		[]string{"e.id = ANY($1::text[])", "e.purged_at IS NULL", "e.deleted_at IS NOT NULL"}, []any{eventIDs, now})
	rows, err := tx.QueryContext(ctx, `
		WITH purged AS (
			UPDATE event_ingest_outbox e
			SET purged_at = $2, message = '', attributes = '{}'::jsonb, hook = '', algorithm = '',
				severity = '', reported_severity = NULL, policy_id = NULL, policy_version = 0
			WHERE `+strings.Join(where, " AND ")+`
			RETURNING e.id, e.occurred_at
		), fired AS (
			DELETE FROM alert_deliveries d USING purged WHERE d.event_id = purged.id
		)
		SELECT id, occurred_at FROM purged
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	marked := map[string]bool{}
	var times []control.EventTime
	for rows.Next() {
		var id string
		var at control.EventTime
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		marked[id] = true
		times = append(times, at)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := touchEventMonths(ctx, tx, times); err != nil {
		return nil, err
	}
	return inRequestOrder(eventIDs, marked), nil
}

// inRequestOrder lists the ids a statement changed as the request named them,
// each once.
func inRequestOrder(requested []string, changed map[string]bool) []string {
	ids := []string{}
	for _, id := range requested {
		if changed[id] {
			ids = append(ids, id)
			delete(changed, id)
		}
	}
	return ids
}

// changeEvents runs change and audits the ids it changed, in one console
// transaction. An id change finds nothing to do for is left out of the answer:
// the event may be in the requested state already, or gone since the caller
// listed it.
func (s *Store) changeEvents(ctx context.Context, action control.AuditAction, eventIDs []string, change func(context.Context, *sql.Tx, time.Time) ([]string, error)) ([]string, error) {
	if len(eventIDs) == 0 {
		return []string{}, nil
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) ([]string, error) {
		changed, err := change(ctx, tx, s.now().UTC())
		if err != nil {
			return nil, err
		}
		if len(changed) > 0 {
			if err := s.audit(ctx, tx, action, "events", map[string]any{"ids": changed, "count": len(changed)}); err != nil {
				return nil, err
			}
		}
		return changed, nil
	})
}

// updateEvents sets columns on the events among eventIDs that meet condition
// and are in the caller's scope, and returns the ids it changed, in request
// order. $1 is eventIDs; values follow from $2.
func updateEvents(ctx context.Context, tx *sql.Tx, eventIDs []string, set string, condition string, values ...any) ([]string, error) {
	where, args := tenancy.FromContext(ctx).PostgreSQL("e.application_id",
		[]string{"e.id = ANY($1::text[])", condition}, append([]any{eventIDs}, values...))
	rows, err := tx.QueryContext(ctx, `
		UPDATE event_ingest_outbox e SET `+set+`
		WHERE `+strings.Join(where, " AND ")+`
		RETURNING e.id
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	updated := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		updated[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return inRequestOrder(eventIDs, updated), nil
}
