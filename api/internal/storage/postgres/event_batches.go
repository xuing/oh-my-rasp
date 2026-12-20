package postgres

import (
	"context"
	"database/sql"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *Store) DeleteEvents(ctx context.Context, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, "event.recycle.delete", eventIDs, func(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
		deleter := callerActor(ctx)
		return updateEvents(ctx, tx, eventIDs, `deleted_at = $2, deleted_by = $3, deleted_by_email = $4, deleted_by_name = $5`,
			`e.deleted_at IS NULL`, now, deleter.ID, deleter.Email, deleter.Name)
	})
}

func (s *Store) RestoreEvents(ctx context.Context, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, "event.recycle.restore", eventIDs, func(ctx context.Context, tx *sql.Tx, _ time.Time) ([]string, error) {
		return updateEvents(ctx, tx, eventIDs, `deleted_at = NULL, deleted_by = NULL, deleted_by_email = NULL, deleted_by_name = NULL`,
			`e.deleted_at IS NOT NULL AND e.purged_at IS NULL`)
	})
}

// PurgeEvents marks events in the recycle bin purged, which hides them from
// every read at once, clears what they reported and queues the retraction of
// their analytics copies (see markEventsPurged). A replica with analytics runs
// the retractions right after commit; the outbox worker retries any that fail.
func (s *Store) PurgeEvents(ctx context.Context, eventIDs []string) ([]string, error) {
	var held claimedRetractions
	purged, err := s.changeEvents(ctx, "event.recycle.purge", eventIDs, func(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
		var err error
		var purged []string
		purged, held, err = s.markEventsPurged(ctx, tx, eventIDs, now, true)
		return purged, err
	})
	if err == nil && held.claim != "" && len(held.retractions) > 0 {
		_, _ = s.runEventRetractions(ctx, held)
	}
	return purged, err
}

// changeEvents judges the batch against the events as they are now
// (control.JudgeEventBatch), runs change and audits the ids it changed, in one
// console transaction.
func (s *Store) changeEvents(ctx context.Context, action string, eventIDs []string, change func(context.Context, *sql.Tx, time.Time) ([]string, error)) ([]string, error) {
	if len(eventIDs) == 0 {
		return []string{}, nil
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) ([]string, error) {
		owners, err := resourceOwners(ctx, tx, control.ResourceEvent, eventIDs)
		if err != nil {
			return nil, err
		}
		if err := control.JudgeEventBatch(tenancy.FromContext(ctx), eventIDs, owners); err != nil {
			return nil, err
		}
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
// and returns the ids it changed, in request order. $1 is eventIDs; values
// follow from $2.
func updateEvents(ctx context.Context, tx *sql.Tx, eventIDs []string, set string, condition string, values ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		UPDATE event_ingest_outbox e SET `+set+`
		WHERE e.id = ANY($1::text[]) AND `+condition+`
		RETURNING e.id
	`, append([]any{eventIDs}, values...)...)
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
	changed := []string{}
	for _, id := range eventIDs {
		if updated[id] {
			changed = append(changed, id)
			delete(updated, id)
		}
	}
	return changed, nil
}
