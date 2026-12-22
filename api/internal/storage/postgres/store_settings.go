package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) ScopeSettings(ctx context.Context, scope control.SettingsScope) (control.ScopeSettings, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.ScopeSettings, error) {
		return s.scopeSettings(ctx, tx, scope)
	})
}

func (s *Store) scopeSettings(ctx context.Context, tx *sql.Tx, scope control.SettingsScope) (control.ScopeSettings, error) {
	application, environment, err := s.storedSettings(ctx, tx, scope)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	settings := control.ResolveSettings(scope, application, environment)
	if scope.EnvironmentID == "" {
		settings.EnvironmentsWithOwn, err = environmentsWithOwn(ctx, tx, scope.ApplicationID)
	}
	return settings, err
}

// environmentsWithOwn reads which environments of the application set
// something themselves. One that cleared all it had set keeps its row.
func environmentsWithOwn(ctx context.Context, tx *sql.Tx, appID string) ([]control.EnvironmentOwnSettings, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT e.id, `+settingsColumns("se")+`
		FROM environments e
		JOIN protection_settings se ON se.environment_id = e.id
		WHERE e.application_id = $1
		ORDER BY e.name COLLATE "C", e.id`, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	environments := []control.EnvironmentOwnSettings{}
	for rows.Next() {
		var id string
		var row settingsRow
		if err := rows.Scan(append([]any{&id}, row.targets()...)...); err != nil {
			return nil, err
		}
		if fields := row.stored().Fields.Names(); len(fields) > 0 {
			environments = append(environments, control.EnvironmentOwnSettings{EnvironmentID: id, Fields: fields})
		}
	}
	return environments, rows.Err()
}

func (s *Store) ResolveApplicationConfig(ctx context.Context, appID string, environmentID string) (control.ApplicationConfig, error) {
	return s.applicationConfig(ctx, s.one(), appID, environmentID)
}

// applicationConfig is what the agents of a scope download, read through q:
// the agent policy pull resolves it inside the transaction that validated
// the agent's placement, so the document is one snapshot.
func (s *Store) applicationConfig(ctx context.Context, q reader, appID string, environmentID string) (control.ApplicationConfig, error) {
	scope := control.SettingsScope{ApplicationID: appID, EnvironmentID: environmentID}
	application, environment, err := s.storedSettings(ctx, q, scope)
	if err != nil {
		return control.ApplicationConfig{}, err
	}
	return control.ResolveSettings(scope, application, environment).AgentConfig(), nil
}

// UpdateScopeSettings writes one scope's settings. The revision a change is
// checked against spans the application's row and the environment's.
func (s *Store) UpdateScopeSettings(ctx context.Context, scope control.SettingsScope, patch control.SettingsPatch) (control.ScopeSettings, error) {
	change, err := control.PrepareSettingsPatch(patch)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.ScopeSettings, error) {
		if err := liveApplication(ctx, tx, scope.ApplicationID); err != nil {
			return control.ScopeSettings{}, err
		}
		application, environment, err := s.storedSettings(ctx, tx, scope)
		if err != nil {
			return control.ScopeSettings{}, err
		}
		fields, err := control.ApplySettingsChange(change, control.ResolveSettings(scope, application, environment))
		if err != nil {
			return control.ScopeSettings{}, err
		}
		stored := application
		if scope.EnvironmentID != "" {
			stored = environment
		}
		if err := s.writeSettings(ctx, tx, scope, fields, stored.Revision); err != nil {
			return control.ScopeSettings{}, err
		}
		if err := s.audit(ctx, tx, control.AuditSettingsUpdate, scope.ApplicationID, change.AuditDetails(scope, application.Name, environment.Name)); err != nil {
			return control.ScopeSettings{}, err
		}
		return s.scopeSettings(ctx, tx, scope)
	})
}

// writeSettings stores a scope's fields: a scope that stored nothing yet
// (revision 0) gets its row, otherwise the row is replaced and its revision
// advanced. Both record the caller as the editor.
func (s *Store) writeSettings(ctx context.Context, tx *sql.Tx, scope control.SettingsScope, fields control.SettingsFields, revision int64) error {
	var entries, decisionModel *string
	if fields.Allowlist.Entries != nil {
		body, err := json.Marshal(*fields.Allowlist.Entries)
		if err != nil {
			return err
		}
		entries = new(string(body))
	}
	if fields.DecisionModel != nil {
		body, err := json.Marshal(fields.DecisionModel)
		if err != nil {
			return err
		}
		decisionModel = new(string(body))
	}
	editor := callerActor(ctx)
	args := []any{scope.ApplicationID, scope.EnvironmentID, fields.Hardening.Mode, fields.Hardening.BlockReflectionAbuse,
		fields.Hardening.BlockProcessExecution, fields.Hardening.OutsideRequest, fields.Allowlist.Enabled, entries, decisionModel,
		editor.ID, editor.Email, editor.Name, s.now().UTC()}
	if revision == 0 {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO protection_settings (application_id, environment_id, hardening_mode, block_reflection_abuse, block_process_execution,
				outside_request, allowlist_enabled, allowlist_entries, decision_model, revision,
				updated_by, updated_by_email, updated_by_name, updated_at)
			VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, 1, NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), $13)
		`, args...)
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE protection_settings
		SET hardening_mode = $3, block_reflection_abuse = $4, block_process_execution = $5, outside_request = $6,
			allowlist_enabled = $7, allowlist_entries = $8::jsonb, decision_model = $9::jsonb, revision = revision + 1,
			updated_by = NULLIF($10, ''), updated_by_email = NULLIF($11, ''), updated_by_name = NULLIF($12, ''), updated_at = $13
		WHERE application_id = $1 AND (CASE WHEN $2 = '' THEN environment_id IS NULL ELSE environment_id = $2 END)
	`, args...)
	return err
}

// storedSettings reads what an application and, for an environment, the
// environment store, in one statement so both come from one snapshot. A
// scope that stores nothing reads as zero StoredSettings.
func (s *Store) storedSettings(ctx context.Context, q reader, scope control.SettingsScope) (control.StoredSettings, control.StoredSettings, error) {
	var applicationName string
	var environmentName sql.NullString
	var application, environment settingsRow
	targets := append([]any{&applicationName, &environmentName}, application.targets()...)
	targets = append(targets, environment.targets()...)
	err := q.QueryRowContext(ctx, `
		SELECT a.name, e.name, `+settingsColumns("sa")+`, `+settingsColumns("se")+`
		FROM applications a
		LEFT JOIN environments e ON e.id = $2 AND e.application_id = a.id
		LEFT JOIN protection_settings sa ON sa.application_id = a.id AND sa.environment_id IS NULL
		LEFT JOIN protection_settings se ON se.environment_id = e.id
		WHERE a.id = $1 AND a.deleted_at IS NULL
	`, scope.ApplicationID, scope.EnvironmentID).Scan(targets...)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && scope.EnvironmentID != "" && !environmentName.Valid) {
		return control.StoredSettings{}, control.StoredSettings{}, control.ErrNotFound
	}
	if err != nil {
		return control.StoredSettings{}, control.StoredSettings{}, err
	}
	own, inner := application.stored(), environment.stored()
	own.Name, inner.Name = applicationName, environmentName.String
	return own, inner, nil
}

// settingsColumns are what one settingsRow is read from.
func settingsColumns(alias string) string {
	return strings.ReplaceAll(`@.hardening_mode, @.block_reflection_abuse, @.block_process_execution, @.outside_request,
		@.allowlist_enabled, @.allowlist_entries::text, @.decision_model::text, COALESCE(@.revision, 0), @.updated_at,
		@.updated_by, @.updated_by_email, @.updated_by_name`, "@", alias)
}

type settingsRow struct {
	mode, outsideRequest              sql.NullString
	reflection, process, allowlistOn  sql.NullBool
	entries, decisionModel            sql.NullString
	revision                          int64
	updatedAt                         sql.NullTime
	editorID, editorEmail, editorName sql.NullString
}

func (r *settingsRow) targets() []any {
	return []any{&r.mode, &r.reflection, &r.process, &r.outsideRequest, &r.allowlistOn, &r.entries, &r.decisionModel,
		&r.revision, &r.updatedAt, &r.editorID, &r.editorEmail, &r.editorName}
}

func (r settingsRow) stored() control.StoredSettings {
	var stored control.StoredSettings
	fields := &stored.Fields
	fields.Hardening.Mode = nullable(r.mode.String, r.mode.Valid)
	fields.Hardening.BlockReflectionAbuse = nullable(r.reflection.Bool, r.reflection.Valid)
	fields.Hardening.BlockProcessExecution = nullable(r.process.Bool, r.process.Valid)
	fields.Hardening.OutsideRequest = nullable(r.outsideRequest.String, r.outsideRequest.Valid)
	fields.Allowlist.Enabled = nullable(r.allowlistOn.Bool, r.allowlistOn.Valid)
	if r.entries.Valid {
		// Every writer stores an array of strings; an element of another type reads as "".
		entries := []string{}
		_ = json.Unmarshal([]byte(r.entries.String), &entries)
		fields.Allowlist.Entries = &entries
	}
	if r.decisionModel.Valid {
		// Every writer, the upgrade from the legacy settings included, stores a whole model.
		model := control.DecisionModel{}
		_ = json.Unmarshal([]byte(r.decisionModel.String), &model)
		fields.DecisionModel = &model
	}
	stored.Revision = r.revision
	stored.UpdatedAt = r.updatedAt.Time
	if r.revision > 0 {
		editor := storedActor(r.editorID.String, r.editorEmail.String, r.editorName.String)
		stored.UpdatedBy = &editor
	}
	return stored
}

func nullable[T any](value T, valid bool) *T {
	if !valid {
		return nil
	}
	return &value
}
