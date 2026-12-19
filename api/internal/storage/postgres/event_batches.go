package postgres

import (
	"context"
	"database/sql"
	"errors"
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

// PurgeEvents marks events in the recycle bin purged, which hides them from
// every read at once, clears what they reported and queues the retraction of
// their analytics copies (see markEventsPurged). A replica with analytics runs
// the retractions right after commit; the outbox worker retries any that fail.
func (s *Store) PurgeEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	var held claimedRetractions
	purged, err := s.changeEvents(ctx, actorID, "event.recycle.purge", eventIDs, func(ctx context.Context, tx *sql.Tx, _ control.User, now time.Time) ([]string, error) {
		var err error
		var purged []string
		purged, held, err = s.markEventsPurged(ctx, tx, eventIDs, now)
		return purged, err
	})
	if err == nil && held.claim != "" && len(held.retractions) > 0 {
		_, _ = s.runEventRetractions(ctx, held)
	}
	return purged, err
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
// the actor's user row, the events by id), and then judges the batch against
// the actor and events as they are now, which can differ from what the edge
// saw when it authorized the request: the actor must still exist and be
// enabled, and an actor who may not see every application must be entitled to
// each event's application, and every event must still exist. Otherwise the
// whole batch is refused as the edge refuses it. An actor who sees every
// application skips ids that do not exist. The locks are held to the end of
// the transaction; the actor is returned as read under them.
func (s *Store) lockEventBatch(ctx context.Context, tx *sql.Tx, actorID string, eventIDs []string) (control.User, error) {
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR SHARE`, s.organizationID); err != nil {
		return control.User{}, err
	}
	// Which applications own the events is read before any of them is locked;
	// an event that appears after this read is judged by its owner below.
	if _, err := tx.ExecContext(ctx, `
		SELECT id FROM applications
		WHERE id IN (SELECT application_id FROM event_ingest_outbox WHERE id = ANY($1::text[]))
		ORDER BY id
		FOR SHARE
	`, eventIDs); err != nil {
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
		owners[id] = owner
	}
	if err := rows.Err(); err != nil {
		return control.User{}, err
	}
	if scope := actor.EntitlementScope(); scope != nil {
		for _, id := range eventIDs {
			if owner, ok := owners[id]; !ok || !scope.Allows(owner) {
				return control.User{}, control.ErrForbidden
			}
		}
	}
	return actor, nil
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
