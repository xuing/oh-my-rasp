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

// recordedActor is the actor with the id as they are now: the account's email
// and name, or only the id for an account that is gone. An empty id is the
// system.
func (s *Store) recordedActor(ctx context.Context, q queryer, actorID string) (control.RecordedActor, error) {
	if actorID == "" {
		return control.RecordedActor{Kind: control.ActorSystem}, nil
	}
	var email, name sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT email::text, name FROM users WHERE id = $1`, actorID).Scan(&email, &name); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return control.RecordedActor{}, err
	}
	return control.UserActor(actorID, email.String, name.String), nil
}

// audit records what the caller did (control.Caller), naming them as the
// account is now: the entry keeps that email and name whatever happens to the
// account, and links to nothing.
func (s *Store) audit(ctx context.Context, q queryer, action string, resource string, details map[string]any) error {
	return s.auditAs(ctx, q, callerActor(ctx), action, resource, details)
}

// callerActor is the caller as an audit entry and a *_by column record them.
func callerActor(ctx context.Context) control.RecordedActor {
	caller := control.Caller(ctx)
	return control.UserActor(caller.ID, caller.Email, caller.Name)
}

// auditAs records what actor did, for a change that has already named its
// actor elsewhere, so that both say the same whatever happens to the account
// between the two writes.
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
	return s.audit(ctx, s.db, action, resource, details)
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
	rows, err := s.db.QueryContext(ctx, selectAuditLogs(conditions, limit+1), args...)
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
	entry, err := scanAuditLog(s.db.QueryRowContext(ctx, `SELECT `+auditColumns+` FROM audit_logs WHERE id = $1`, auditLogID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.AuditLog{}, control.ErrNotFound
	}
	return entry, err
}

// auditExport reads the entries of an export from one repeatable-read
// snapshot, row by row, so what Truncated says holds for what Entries yields
// and no more than a row is held in memory.
type auditExport struct {
	tx        *sql.Tx
	rows      *sql.Rows
	truncated bool
}

func (s *Store) ExportAuditLogs(ctx context.Context, filter control.AuditFilter, limit int) (control.AuditExport, error) {
	tx, err := s.beginExportSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	export, err := openAuditExport(ctx, tx, filter, limit)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return export, nil
}

// beginExportSnapshot opens the one snapshot an export reads, so that the
// count that decides whether it is truncated and the rows it holds are of
// the same log however many entries are recorded between the two queries.
func (s *Store) beginExportSnapshot(ctx context.Context) (*sql.Tx, error) {
	return s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
}

func openAuditExport(ctx context.Context, tx *sql.Tx, filter control.AuditFilter, limit int) (*auditExport, error) {
	conditions, args := auditWhere(filter, nil)
	matching, err := countMatchingAuditLogs(ctx, tx, conditions, args, limit)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, selectAuditLogs(conditions, limit), args...)
	if err != nil {
		return nil, err
	}
	return &auditExport{tx: tx, rows: rows, truncated: matching > limit}, nil
}

// countMatchingAuditLogs counts the entries the conditions select, up to one
// more than limit, which is all an export needs to know.
func countMatchingAuditLogs(ctx context.Context, tx *sql.Tx, conditions []string, args []any, limit int) (int, error) {
	where := ""
	if len(conditions) > 0 {
		where = ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	var matching int
	err := tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FROM (SELECT 1 FROM audit_logs%s LIMIT %d) AS counted`, where, limit+1), args...).Scan(&matching)
	return matching, err
}

func (e *auditExport) Truncated() bool { return e.truncated }

func (e *auditExport) Entries() iter.Seq2[control.AuditLog, error] {
	return func(yield func(control.AuditLog, error) bool) {
		for e.rows.Next() {
			entry, err := scanAuditLog(e.rows)
			if !yield(entry, err) || err != nil {
				return
			}
		}
		if err := e.rows.Err(); err != nil {
			yield(control.AuditLog{}, err)
		}
	}
}

func (e *auditExport) Close() error {
	_ = e.rows.Close()
	return e.tx.Rollback()
}
