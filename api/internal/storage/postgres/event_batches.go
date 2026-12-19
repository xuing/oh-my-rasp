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

// PurgeEvents marks events in the recycle bin purged, which hides them from
// every read at once. An event that may have reached analytics (it was
// claimed for delivery or delivered) also owes analytics a deletion, which a
// queued job pays: once right after commit, again after any delivery that
// claimed the event can no longer land, and then it clears the payload. This
// holds whatever the replica that purges is configured with. An event that
// never left Postgres has its payload cleared at once.
func (s *Store) PurgeEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	var job *eventPurge
	purged, err := s.changeEvents(ctx, actorID, "event.recycle.purge", eventIDs, func(ctx context.Context, tx *sql.Tx, _ control.User, now time.Time) ([]string, error) {
		purged, owed, err := markEventsPurged(ctx, tx, eventIDs, now)
		if err != nil || len(purged) == 0 {
			return purged, err
		}
		if unowed := slices.DeleteFunc(slices.Clone(purged), func(id string) bool { return slices.Contains(owed, id) }); len(unowed) > 0 {
			if err := clearPurgedPayload(ctx, tx, unowed); err != nil {
				return nil, err
			}
		}
		if len(owed) > 0 {
			job, err = s.queueEventPurge(ctx, tx, owed)
		}
		return purged, err
	})
	if err == nil && job != nil && s.analytics != nil {
		_, _ = s.runEventPurge(ctx, *job, eventPurgeLease)
	}
	return purged, err
}

// markEventsPurged purges the events among eventIDs that are in the recycle
// bin and returns them in request order, with those among them that may have
// reached analytics. The caller holds the events' locks.
func markEventsPurged(ctx context.Context, tx *sql.Tx, eventIDs []string, now time.Time) (purged []string, owed []string, err error) {
	rows, err := tx.QueryContext(ctx, `
		UPDATE event_ingest_outbox e SET purged_at = $2
		WHERE e.id = ANY($1::text[]) AND e.deleted_at IS NOT NULL AND e.purged_at IS NULL
		RETURNING e.id, e.claimed_by IS NOT NULL OR e.delivered_to_clickhouse_at IS NOT NULL
	`, eventIDs, now)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	marked := map[string]bool{}
	for rows.Next() {
		var id string
		var mayBeInAnalytics bool
		if err := rows.Scan(&id, &mayBeInAnalytics); err != nil {
			return nil, nil, err
		}
		marked[id] = mayBeInAnalytics
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	purged = []string{}
	for _, id := range eventIDs {
		if mayBeInAnalytics, ok := marked[id]; ok {
			purged = append(purged, id)
			if mayBeInAnalytics {
				owed = append(owed, id)
			}
			delete(marked, id)
		}
	}
	return purged, owed, nil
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
