package postgres

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/storage/entitlements"
)

func (s *Store) DeleteEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.delete", eventIDs, func(ctx context.Context, tx *sql.Tx, actor control.User, now time.Time) ([]string, error) {
		return updateEvents(ctx, tx, eventIDs, `deleted_at = $2, deleted_by = $3, deleted_by_email = $4`,
			`e.deleted_at IS NULL`, now, actor.ID, actor.Email)
	})
}

func (s *Store) RestoreEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.restore", eventIDs, func(ctx context.Context, tx *sql.Tx, _ control.User, _ time.Time) ([]string, error) {
		return updateEvents(ctx, tx, eventIDs, `deleted_at = NULL, deleted_by = NULL, deleted_by_email = NULL`,
			`e.deleted_at IS NOT NULL AND e.purged_at IS NULL`)
	})
}

// PurgeEvents purges events in the recycle bin, which hides them from every
// read at once (see purgeEvents). Analytics never held their content, and
// drops them from its counts when it rebuilds their months.
func (s *Store) PurgeEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.purge", eventIDs, func(ctx context.Context, tx *sql.Tx, _ control.User, now time.Time) ([]string, error) {
		return purgeEvents(ctx, tx, eventIDs, now)
	})
}

// purgeEvents purges the events among eventIDs that are in the recycle bin,
// in one statement: it marks them, clears what they reported (the rows stay
// so their ids keep deduplicating replayed batches) and removes the alert
// deliveries they fired; then it bumps their months. It returns the purged
// ids in request order. The caller holds the events' locks, so an event is
// always taken before its deliveries.
func purgeEvents(ctx context.Context, tx *sql.Tx, eventIDs []string, now time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		WITH purged AS (
			UPDATE event_ingest_outbox e
			SET purged_at = $2, message = '', attributes = '{}'::jsonb, hook = '', algorithm = '',
				severity = '', reported_severity = NULL, policy_id = NULL, policy_version = 0
			WHERE e.id = ANY($1::text[]) AND e.purged_at IS NULL AND e.deleted_at IS NOT NULL
			RETURNING e.id, e.occurred_at
		), fired AS (
			DELETE FROM alert_deliveries d USING purged WHERE d.event_id = purged.id
		)
		SELECT id, occurred_at FROM purged
	`, eventIDs, now)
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
	purged := []string{}
	for _, id := range eventIDs {
		if marked[id] {
			purged = append(purged, id)
		}
	}
	return purged, nil
}

// changeEvents runs change in one transaction, after locking the batch, and
// audits the ids it changed.
func (s *Store) changeEvents(ctx context.Context, actorID string, action string, eventIDs []string, change func(context.Context, *sql.Tx, control.User, time.Time) ([]string, error)) ([]string, error) {
	if len(eventIDs) == 0 {
		return []string{}, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	actor, err := s.lockEventBatch(ctx, tx, actorID, eventIDs)
	if err != nil {
		return nil, err
	}
	changed, err := change(ctx, tx, actor, s.now().UTC())
	if err != nil {
		return nil, err
	}
	if len(changed) > 0 {
		if err := s.audit(ctx, tx, actorID, action, "events", map[string]any{"ids": changed, "count": len(changed)}); err != nil {
			return nil, err
		}
	}
	return changed, tx.Commit()
}

// lockEventBatch takes the locks a change to the events of a batch needs, in
// the order every writer uses (organization, the events' applications by id,
// the actor's user row, the events by id), and then judges the batch with
// control.JudgeEventBatch against the actor and events as they are now, which
// can differ from what the edge saw when it authorized the request. An actor
// who is gone or disabled is refused as signed out. An event counts as
// resolved only when its application is among those locked here: one that
// appeared after the applications were read, under an application not
// locked, is judged as an id that names no event. The locks are held to the
// end of the transaction; the actor is returned as read under them.
func (s *Store) lockEventBatch(ctx context.Context, tx *sql.Tx, actorID string, eventIDs []string) (control.User, error) {
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR SHARE`, s.organizationID); err != nil {
		return control.User{}, err
	}
	applications, err := queryStrings(ctx, tx, `
		SELECT id FROM applications
		WHERE organization_id = $2 AND id IN (SELECT application_id FROM event_ingest_outbox WHERE id = ANY($1::text[]))
		ORDER BY id
		FOR SHARE
	`, eventIDs, s.organizationID)
	if err != nil {
		return control.User{}, err
	}
	var enabled int
	if err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM users WHERE id = $1 AND organization_id = $2 AND disabled_at IS NULL FOR SHARE
	`, actorID, s.organizationID).Scan(&enabled); errors.Is(err, sql.ErrNoRows) {
		return control.User{}, control.ErrUnauthorized
	} else if err != nil {
		return control.User{}, err
	}
	// A statement of its own, after the lock: its snapshot sees what the
	// transaction that held the row committed.
	actor, err := entitlements.ScanUser(tx.QueryRowContext(ctx, `SELECT `+entitlements.UserColumns+` FROM users u WHERE u.id = $1`, actorID))
	if err != nil {
		return control.User{}, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, application_id FROM event_ingest_outbox WHERE id = ANY($1::text[]) ORDER BY id COLLATE "C" FOR UPDATE
	`, eventIDs)
	if err != nil {
		return control.User{}, err
	}
	defer rows.Close()
	owners := map[string]string{}
	for rows.Next() {
		var id, owner string
		if err := rows.Scan(&id, &owner); err != nil {
			return control.User{}, err
		}
		if slices.Contains(applications, owner) {
			owners[id] = owner
		}
	}
	if err := rows.Err(); err != nil {
		return control.User{}, err
	}
	return actor, control.JudgeEventBatch(actor, eventIDs, owners)
}

// updateEvents sets columns on the events among eventIDs that meet condition
// and returns the ids it changed, in request order. The caller holds the
// events' locks. $1 is eventIDs; values follow from $2.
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
