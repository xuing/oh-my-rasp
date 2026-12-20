package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) ScopeSettings(ctx context.Context, scope control.SettingsScope) (control.ScopeSettings, error) {
	application, environment, err := s.storedSettings(ctx, s.db, scope)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	return control.ResolveSettings(scope, application, environment), nil
}

func (s *Store) ResolveApplicationConfig(ctx context.Context, appID string, environmentID string) (control.ApplicationConfig, error) {
	return s.applicationConfig(ctx, s.db, appID, environmentID)
}

// applicationConfig is what the agents of a scope download, read through q:
// the agent policy pull resolves it inside the transaction that validated
// the agent's placement, so the document is one snapshot.
func (s *Store) applicationConfig(ctx context.Context, q queryer, appID string, environmentID string) (control.ApplicationConfig, error) {
	scope := control.SettingsScope{ApplicationID: appID, EnvironmentID: environmentID}
	application, environment, err := s.storedSettings(ctx, q, scope)
	if err != nil {
		return control.ApplicationConfig{}, err
	}
	return control.ResolveSettings(scope, application, environment).AgentConfig(), nil
}

// UpdateScopeSettings writes one scope's settings under the application row
// lock, which every settings write of the application takes, an
// environment's included: the revision a change is checked against spans the
// application's row and the environment's, so it is read, checked and bumped
// with no other writer in between.
func (s *Store) UpdateScopeSettings(ctx context.Context, actorID string, scope control.SettingsScope, patch control.SettingsPatch) (control.ScopeSettings, error) {
	change, err := control.PrepareSettingsPatch(patch)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	defer rollback(tx)
	exists, err := rowExists(ctx, tx, `
		SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE
	`, scope.ApplicationID, s.organizationID)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	if !exists {
		return control.ScopeSettings{}, control.ErrNotFound
	}
	if scope.EnvironmentID != "" {
		// Holding the environment row keeps it from being deleted until the write commits.
		exists, err := rowExists(ctx, tx, `
			SELECT 1 FROM environments WHERE id = $1 AND application_id = $2 FOR KEY SHARE
		`, scope.EnvironmentID, scope.ApplicationID)
		if err != nil {
			return control.ScopeSettings{}, err
		}
		if !exists {
			return control.ScopeSettings{}, control.ErrNotFound
		}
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
	if err := s.writeSettings(ctx, tx, actorID, scope, fields, stored.Revision); err != nil {
		return control.ScopeSettings{}, err
	}
	if err := s.audit(ctx, tx, actorID, "settings.update", scope.ApplicationID, change.AuditDetails(scope)); err != nil {
		return control.ScopeSettings{}, err
	}
	application, environment, err = s.storedSettings(ctx, tx, scope)
	if err != nil {
		return control.ScopeSettings{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.ScopeSettings{}, err
	}
	return control.ResolveSettings(scope, application, environment), nil
}

// writeSettings stores a scope's fields: a scope that stored nothing yet
// (revision 0) gets its row, otherwise the row is replaced and its revision
// bumped. The editor is recorded as the id and the email the user has now.
func (s *Store) writeSettings(ctx context.Context, tx *sql.Tx, actorID string, scope control.SettingsScope, fields control.SettingsFields, revision int64) error {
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
	args := []any{scope.ApplicationID, scope.EnvironmentID, fields.Hardening.Mode, fields.Hardening.BlockReflectionAbuse,
		fields.Hardening.BlockProcessExecution, fields.Hardening.OutsideRequest, fields.Allowlist.Enabled, entries, decisionModel,
		actorID, s.now().UTC()}
	if revision == 0 {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO protection_settings (application_id, environment_id, hardening_mode, block_reflection_abuse, block_process_execution,
				outside_request, allowlist_enabled, allowlist_entries, decision_model, revision, updated_by, updated_by_email, updated_at)
			VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, 1, $10, (SELECT email FROM users WHERE id = $10), $11)
		`, args...)
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE protection_settings
		SET hardening_mode = $3, block_reflection_abuse = $4, block_process_execution = $5, outside_request = $6,
			allowlist_enabled = $7, allowlist_entries = $8::jsonb, decision_model = $9::jsonb,
			revision = revision + 1, updated_by = $10, updated_by_email = (SELECT email FROM users WHERE id = $10), updated_at = $11
		WHERE application_id = $1 AND (CASE WHEN $2 = '' THEN environment_id IS NULL ELSE environment_id = $2 END)
	`, args...)
	return err
}

// storedSettings reads what an application and, for an environment, the
// environment store, in one statement so both come from one snapshot. A
// scope that stores nothing reads as zero StoredSettings.
func (s *Store) storedSettings(ctx context.Context, q queryer, scope control.SettingsScope) (control.StoredSettings, control.StoredSettings, error) {
	var environmentFound bool
	var application, environment settingsRow
	targets := append([]any{&environmentFound}, application.targets()...)
	targets = append(targets, environment.targets()...)
	err := q.QueryRowContext(ctx, `
		SELECT e.id IS NOT NULL,
			sa.hardening_mode, sa.block_reflection_abuse, sa.block_process_execution, sa.outside_request,
			sa.allowlist_enabled, sa.allowlist_entries::text, sa.decision_model::text, COALESCE(sa.revision, 0), sa.updated_at,
			sa.updated_by, sa.updated_by_email,
			se.hardening_mode, se.block_reflection_abuse, se.block_process_execution, se.outside_request,
			se.allowlist_enabled, se.allowlist_entries::text, se.decision_model::text, COALESCE(se.revision, 0), se.updated_at,
			se.updated_by, se.updated_by_email
		FROM applications a
		LEFT JOIN environments e ON e.id = $2 AND e.application_id = a.id
		LEFT JOIN protection_settings sa ON sa.application_id = a.id AND sa.environment_id IS NULL
		LEFT JOIN protection_settings se ON se.environment_id = e.id
		WHERE a.id = $1 AND a.organization_id = $3 AND a.deleted_at IS NULL
	`, scope.ApplicationID, scope.EnvironmentID, s.organizationID).Scan(targets...)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && scope.EnvironmentID != "" && !environmentFound) {
		return control.StoredSettings{}, control.StoredSettings{}, control.ErrNotFound
	}
	if err != nil {
		return control.StoredSettings{}, control.StoredSettings{}, err
	}
	return application.stored(), environment.stored(), nil
}

type settingsRow struct {
	mode, outsideRequest             sql.NullString
	reflection, process, allowlistOn sql.NullBool
	entries, decisionModel           sql.NullString
	revision                         int64
	updatedAt                        sql.NullTime
	editorID, editorEmail            sql.NullString
}

func (r *settingsRow) targets() []any {
	return []any{&r.mode, &r.reflection, &r.process, &r.outsideRequest, &r.allowlistOn, &r.entries, &r.decisionModel,
		&r.revision, &r.updatedAt, &r.editorID, &r.editorEmail}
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
	if r.editorID.Valid {
		stored.UpdatedBy = &control.SettingsEditor{ID: r.editorID.String, Email: r.editorEmail.String}
	}
	return stored
}

func nullable[T any](value T, valid bool) *T {
	if !valid {
		return nil
	}
	return &value
}
