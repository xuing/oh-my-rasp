package postgres

import (
	"context"
	"database/sql"

	"github.com/ohmyrasp/control-plane/internal/control"
)

const systemSettingsColumns = `revision, COALESCE(public_url, ''), COALESCE(agent_minimum_version, ''), COALESCE(updated_by, ''), COALESCE(updated_by_email, ''), COALESCE(updated_by_name, ''), updated_at`

func scanSystemSettings(row interface{ Scan(...any) error }) (control.SystemSettings, error) {
	var settings control.SystemSettings
	var by, email, name string
	var updatedAt sql.NullTime
	if err := row.Scan(&settings.Revision, &settings.PublicURL, &settings.AgentMinimumVersion, &by, &email, &name, &updatedAt); err != nil {
		return control.SystemSettings{}, err
	}
	if updatedAt.Valid {
		settings.UpdatedAt = updatedAt.Time.UTC()
		actor := storedActor(by, email, name)
		settings.UpdatedBy = &actor
	}
	return settings, nil
}

// GetSystemSettings reads the installation's settings in one statement.
func (s *Store) GetSystemSettings(ctx context.Context) (control.SystemSettings, error) {
	return s.systemSettings(ctx, s.one())
}

// systemSettings reads the settings through q. The row exists from the
// start (migration type_system_settings); one nobody has edited holds no value and no editor.
func (s *Store) systemSettings(ctx context.Context, q reader) (control.SystemSettings, error) {
	return scanSystemSettings(q.QueryRowContext(ctx, `SELECT `+systemSettingsColumns+` FROM installation_settings`))
}

// UpdateSystemSettings changes the members the change names and no other,
// when the change was prepared against the current revision; the audit entry
// says exactly what it changed. A change that changes nothing writes nothing
// and advances nothing.
func (s *Store) UpdateSystemSettings(ctx context.Context, change control.SystemSettingsChange) (control.SystemSettings, error) {
	if err := change.Normalize(); err != nil {
		return control.SystemSettings{}, err
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.SystemSettings, error) {
		current, err := s.systemSettings(ctx, tx)
		if err != nil {
			return control.SystemSettings{}, err
		}
		if err := revise("system settings", current, current.Revision, change.ExpectedRevision); err != nil {
			return control.SystemSettings{}, err
		}
		next, details := current.Apply(change)
		if len(details) == 0 {
			return current, nil
		}
		// One identity for the whole change: the row and the audit entry both
		// carry it.
		actor := callerActor(ctx)
		next.UpdatedAt, next.UpdatedBy = s.auditTime(), &actor
		if err := tx.QueryRowContext(ctx, `
			UPDATE installation_settings
			SET public_url = NULLIF($1, ''), agent_minimum_version = NULLIF($2, ''),
				updated_by = NULLIF($3, ''), updated_by_email = NULLIF($4, ''), updated_by_name = NULLIF($5, ''),
				updated_at = $6, revision = revision + 1
			RETURNING revision
		`, next.PublicURL, next.AgentMinimumVersion, actor.ID, actor.Email, actor.Name, next.UpdatedAt).Scan(&next.Revision); err != nil {
			return control.SystemSettings{}, err
		}
		if err := s.auditAs(ctx, tx, actor, control.AuditSystemSettingsUpdate, "system-settings", details); err != nil {
			return control.SystemSettings{}, err
		}
		return next, nil
	})
}
