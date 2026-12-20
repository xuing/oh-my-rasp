package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// audit records what the caller did (control.Caller), naming them as the
// door read the account: the entry keeps that email and name whatever happens
// to the account later, and links to nothing.
func (s *Store) audit(ctx context.Context, q queryer, action string, resource string, details map[string]any) error {
	return s.auditAs(ctx, q, callerActor(ctx), action, resource, details)
}

// callerActor is the caller as an audit entry and a *_by column record them.
func callerActor(ctx context.Context) control.RecordedActor {
	caller := control.Caller(ctx)
	return control.UserActor(caller.ID, caller.Email, caller.Name)
}

// auditAs records what actor did: a user who is not the caller (one signing
// in or out), the system for a maintenance job, or the caller named once for
// a change that also records them elsewhere.
func (s *Store) auditAs(ctx context.Context, q queryer, actor control.RecordedActor, action string, resource string, details map[string]any) error {
	body, err := json.Marshal(emptyMap(details))
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_kind, actor_id, actor_email, actor_name, action, resource, details, created_at)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, ''), $6, $7, $8::jsonb, $9)
	`, control.NewID("aud"), string(actor.Kind), actor.ID, actor.Email, actor.Name, action, resource, string(body), s.auditTime())
	return err
}

// auditTime is the time an entry is recorded at, in the microseconds the
// database keeps, so cursors made from stored times compare exactly.
func (s *Store) auditTime() time.Time {
	return s.now().UTC().Truncate(time.Microsecond)
}

func (s *Store) RecordAuditLog(ctx context.Context, action string, resource string, details map[string]any) error {
	return s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		return s.audit(ctx, tx, action, resource, details)
	})
}

const auditColumns = `id, actor_kind, COALESCE(actor_id, ''), COALESCE(actor_email, ''), COALESCE(actor_name, ''), action, resource, details::text, created_at`

// auditWhere is the conditions that select the entries of filter after a
// cursor, numbering its arguments from the one after args.
func auditWhere(filter control.AuditFilter, after *control.AuditCursor) ([]string, []any) {
	var conditions []string
	var args []any
	arg := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	if filter.ActorID != "" {
		conditions = append(conditions, "actor_id = "+arg(filter.ActorID))
	}
	if filter.Action != "" {
		conditions = append(conditions, "action = "+arg(filter.Action))
	}
	if filter.Resource != "" {
		conditions = append(conditions, "starts_with(resource, "+arg(filter.Resource)+")")
	}
	if filter.From != nil {
		conditions = append(conditions, "created_at >= "+arg(*filter.From))
	}
	if filter.To != nil {
		conditions = append(conditions, "created_at < "+arg(*filter.To))
	}
	if after != nil {
		conditions = append(conditions, fmt.Sprintf(`(created_at, id COLLATE "C") < (%s, %s)`, arg(after.CreatedAt), arg(after.ID)))
	}
	return conditions, args
}

func selectAuditLogs(conditions []string, limit int) string {
	query := `SELECT ` + auditColumns + ` FROM audit_logs`
	if len(conditions) > 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	return query + fmt.Sprintf(` ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT %d`, limit)
}

func scanAuditLog(row interface{ Scan(...any) error }) (control.AuditLog, error) {
	var entry control.AuditLog
	var kind, details string
	if err := row.Scan(&entry.ID, &kind, &entry.Actor.ID, &entry.Actor.Email, &entry.Actor.Name, &entry.Action, &entry.Resource, &details, &entry.CreatedAt); err != nil {
		return control.AuditLog{}, err
	}
	entry.Actor.Kind = control.ActorKind(kind)
	entry.CreatedAt = entry.CreatedAt.UTC()
	if err := json.Unmarshal([]byte(details), &entry.Details); err != nil {
		return control.AuditLog{}, err
	}
	return entry, nil
}

func (s *Store) ListAuditLogs(ctx context.Context, filter control.AuditFilter, after *control.AuditCursor, limit int) (control.AuditPage, error) {
	conditions, args := auditWhere(filter, after)
	rows, err := s.one().QueryContext(ctx, selectAuditLogs(conditions, limit+1), args...)
	if err != nil {
		return control.AuditPage{}, err
	}
	defer rows.Close()
	var page control.AuditPage
	for rows.Next() {
		entry, err := scanAuditLog(rows)
		if err != nil {
			return control.AuditPage{}, err
		}
		page.Items = append(page.Items, entry)
	}
	if err := rows.Err(); err != nil {
		return control.AuditPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		next := control.CursorOf(page.Items[limit-1])
		page.Next = &next
	}
	return page, nil
}

func (s *Store) GetAuditLog(ctx context.Context, auditLogID string) (control.AuditLog, error) {
	entry, err := scanAuditLog(s.one().QueryRowContext(ctx, `SELECT `+auditColumns+` FROM audit_logs WHERE id = $1`, auditLogID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.AuditLog{}, control.ErrNotFound
	}
	return entry, err
}

// auditExport reads the entries of an export from one snapshot, row by row,
// so what Truncated says holds for what Entries yields and no more than a row
// is held in memory. The snapshot opens before ExportAuditLogs returns and
// stays open, inside the door, until Entries ends or Close is called.
type auditExport struct {
	truncated bool
	next      func() (control.AuditLog, error, bool)
	stop      func()
}

func (s *Store) ExportAuditLogs(ctx context.Context, filter control.AuditFilter, limit int) (control.AuditExport, error) {
	export := &auditExport{}
	next, stop := iter.Pull2(s.auditEntries(ctx, filter, limit, &export.truncated))
	first, err, more := next()
	if err != nil {
		stop()
		return nil, err
	}
	pending := more
	export.next = func() (control.AuditLog, error, bool) {
		if pending {
			pending = false
			return first, nil, true
		}
		return next()
	}
	export.stop = stop
	return export, nil
}

// auditEntries yields the entries of an export from one snapshot, setting
// truncated before the first.
func (s *Store) auditEntries(ctx context.Context, filter control.AuditFilter, limit int, truncated *bool) iter.Seq2[control.AuditLog, error] {
	return func(yield func(control.AuditLog, error) bool) {
		err := s.transact(ctx, read, func(ctx context.Context, tx *sql.Tx) error {
			conditions, args := auditWhere(filter, nil)
			matching, err := countMatchingAuditLogs(ctx, tx, conditions, args, limit)
			if err != nil {
				return err
			}
			*truncated = matching > limit
			rows, err := tx.QueryContext(ctx, selectAuditLogs(conditions, limit), args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				entry, err := scanAuditLog(rows)
				if err != nil {
					return err
				}
				if !yield(entry, nil) {
					return nil
				}
			}
			return rows.Err()
		})
		if err != nil {
			yield(control.AuditLog{}, err)
		}
	}
}

func (e *auditExport) Truncated() bool { return e.truncated }

func (e *auditExport) Entries() iter.Seq2[control.AuditLog, error] {
	return func(yield func(control.AuditLog, error) bool) {
		for {
			entry, err, more := e.next()
			if !more || !yield(entry, err) || err != nil {
				return
			}
		}
	}
}

func (e *auditExport) Close() error {
	e.stop()
	return nil
}

// countMatchingAuditLogs counts the entries the conditions select, up to one
// more than limit, which is all an export needs to know.
func countMatchingAuditLogs(ctx context.Context, q reader, conditions []string, args []any, limit int) (int, error) {
	where := ""
	if len(conditions) > 0 {
		where = ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	var matching int
	err := q.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FROM (SELECT 1 FROM audit_logs%s LIMIT %d) AS counted`, where, limit+1), args...).Scan(&matching)
	return matching, err
}
