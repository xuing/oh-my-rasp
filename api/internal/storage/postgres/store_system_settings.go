package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ohmyrasp/control-plane/internal/control"
)

const systemSettingsColumns = `COALESCE(public_url, ''), COALESCE(agent_minimum_version, ''), COALESCE(updated_by, ''), COALESCE(updated_by_email, ''), COALESCE(updated_by_name, ''), updated_at`

func scanSystemSettings(row interface{ Scan(...any) error }) (control.SystemSettings, error) {
	var settings control.SystemSettings
	var by, email, name string
	var updatedAt sql.NullTime
	if err := row.Scan(&settings.PublicURL, &settings.AgentMinimumVersion, &by, &email, &name, &updatedAt); err != nil {
		return control.SystemSettings{}, err
	}
	if updatedAt.Valid {
		settings.UpdatedAt = updatedAt.Time.UTC()
		actor := control.UserActor(by, email, name)
		if by == "" {
			actor = control.RecordedActor{Kind: control.ActorSystem}
		}
		settings.UpdatedBy = &actor
	}
	return settings, nil
}

// GetSystemSettings reads the organization's settings in one statement. An
// organization nobody has configured has no row, and every setting is unset.
func (s *Store) GetSystemSettings(ctx context.Context) (control.SystemSettings, error) {
	return s.systemSettings(ctx, s.db, "")
}

// systemSettings reads the settings through q, which may be a transaction or
// a snapshot, with the row locked when lock is a locking clause.
func (s *Store) systemSettings(ctx context.Context, q queryer, lock string) (control.SystemSettings, error) {
	settings, err := scanSystemSettings(q.QueryRowContext(ctx, `SELECT `+systemSettingsColumns+` FROM organization_settings WHERE organization_id = $1 `+lock, s.organizationID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.SystemSettings{}, nil
	}
	return settings, err
}

// UpdateSystemSettings changes the members the change names and no other. The
// row is locked while it is read and written, so two administrators changing
// different members both keep their change, and an audit entry says exactly
// what each one changed.
func (s *Store) UpdateSystemSettings(ctx context.Context, actorID string, change control.SystemSettingsChange) (control.SystemSettings, error) {
	if err := change.Normalize(); err != nil {
		return control.SystemSettings{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.SystemSettings{}, err
	}
	defer rollback(tx)
	// Creating the row first gives the first change something to lock.
	if _, err := tx.ExecContext(ctx, `INSERT INTO organization_settings (organization_id) VALUES ($1) ON CONFLICT (organization_id) DO NOTHING`, s.organizationID); err != nil {
		return control.SystemSettings{}, err
	}
	current, err := s.systemSettings(ctx, tx, "FOR UPDATE")
	if err != nil {
		return control.SystemSettings{}, err
	}
	next, details := current.Apply(change)
	if len(details) == 0 {
		return current, nil
	}
	var email, name sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT email::text, name FROM users WHERE id = $1`, actorID).Scan(&email, &name); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return control.SystemSettings{}, err
	}
	updatedAt := s.auditTime()
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_settings
		SET public_url = NULLIF($2, ''), agent_minimum_version = NULLIF($3, ''),
			updated_by = NULLIF($4, ''), updated_by_email = NULLIF($5, ''), updated_by_name = NULLIF($6, ''), updated_at = $7
		WHERE organization_id = $1
	`, s.organizationID, next.PublicURL, next.AgentMinimumVersion, actorID, email.String, name.String, updatedAt); err != nil {
		return control.SystemSettings{}, err
	}
	if err := s.audit(ctx, tx, actorID, "system_settings.update", "system-settings", details); err != nil {
		return control.SystemSettings{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.SystemSettings{}, err
	}
	actor := control.UserActor(actorID, email.String, name.String)
	next.UpdatedAt, next.UpdatedBy = updatedAt, &actor
	return next, nil
}
