package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func sanitizeCachedPolicy(policy *control.PolicyVersion) {
	if policy == nil || policy.Config == nil || policy.Config.DecisionModel == nil {
		return
	}
	policy.Config.DecisionModel = control.MaskDecisionModelSetting(policy.Config.DecisionModel)
}

func (s *Store) DeleteApplicationSetting(ctx context.Context, actorID string, appID string, environmentID string, key string) error {
	appID = strings.TrimSpace(appID)
	environmentID = strings.TrimSpace(environmentID)
	key = normalizeSettingKey(key)
	if appID == "" {
		return fmt.Errorf("%w: application id is required", control.ErrInvalid)
	}
	if !control.IsApplicationScopedSetting(key) {
		return fmt.Errorf("%w: setting key is not application-scoped", control.ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err := s.validateApplicationSettingScope(ctx, tx, appID, environmentID); err != nil {
		return err
	}
	if environmentID != "" {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM application_settings
			WHERE application_id = $1 AND environment_id = $2 AND key = $3
		`, appID, environmentID, key); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM application_settings
			WHERE application_id = $1 AND environment_id IS NULL AND key = $2
		`, appID, key); err != nil {
			return err
		}
	}
	if err := s.audit(ctx, tx, actorID, "application_settings.delete", appID, map[string]any{"environment_id": environmentID, "key": key}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.agentPolicyCache != nil {
		_ = s.agentPolicyCache.InvalidateAgentPolicies(ctx)
	}
	return nil
}

func (s *Store) attachSavedDecisionModel(ctx context.Context, q queryer, settings map[string]control.ApplicationSetting, appID string, environmentID string) error {
	if environmentID != "" {
		if setting, err := s.applicationSettingByScope(ctx, q, appID, environmentID, control.SettingKeyDecisionModel); err == nil {
			settings[control.SettingKeyDecisionModel] = setting
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	setting, err := s.applicationSettingByScope(ctx, q, appID, "", control.SettingKeyDecisionModel)
	if err == nil {
		settings[control.SettingKeyDecisionModel] = setting
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

func (s *Store) mergeDecisionModelSecret(ctx context.Context, q queryer, setting *control.ApplicationSetting) error {
	if setting == nil || setting.Key != control.SettingKeyDecisionModel {
		return nil
	}
	existing, err := s.applicationSettingByScopeForUpdate(ctx, q, setting.ApplicationID, setting.EnvironmentID, setting.Key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			control.MergeDecisionModelSecret(setting.Value, nil)
			return nil
		}
		return err
	}
	control.MergeDecisionModelSecret(setting.Value, existing.Value)
	return nil
}

func (s *Store) validateApplicationSettingScope(ctx context.Context, q queryer, appID string, environmentID string) error {
	exists, err := rowExists(ctx, q, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, appID, s.organizationID)
	if err != nil {
		return err
	}
	if !exists {
		return control.ErrNotFound
	}
	if environmentID == "" {
		return nil
	}
	exists, err = rowExists(ctx, q, `SELECT 1 FROM environments WHERE id = $1 AND application_id = $2`, environmentID, appID)
	if err != nil {
		return err
	}
	if !exists {
		return control.ErrNotFound
	}
	return nil
}

func (s *Store) applicationSettingByScope(ctx context.Context, q queryer, appID string, environmentID string, key string) (control.ApplicationSetting, error) {
	if environmentID != "" {
		return scanApplicationSetting(q.QueryRowContext(ctx, `
			SELECT application_id, COALESCE(environment_id, ''), key, value::text, COALESCE(updated_by, ''), updated_at
			FROM application_settings
			WHERE application_id = $1 AND key = $2 AND environment_id = $3
		`, appID, normalizeSettingKey(key), environmentID))
	}
	return scanApplicationSetting(q.QueryRowContext(ctx, `
		SELECT application_id, COALESCE(environment_id, ''), key, value::text, COALESCE(updated_by, ''), updated_at
		FROM application_settings
		WHERE application_id = $1 AND key = $2 AND environment_id IS NULL
	`, appID, normalizeSettingKey(key)))
}

func (s *Store) applicationSettingByScopeForUpdate(ctx context.Context, q queryer, appID string, environmentID string, key string) (control.ApplicationSetting, error) {
	if environmentID != "" {
		return scanApplicationSetting(q.QueryRowContext(ctx, `
			SELECT application_id, COALESCE(environment_id, ''), key, value::text, COALESCE(updated_by, ''), updated_at
			FROM application_settings
			WHERE application_id = $1 AND key = $2 AND environment_id = $3
			FOR UPDATE
		`, appID, normalizeSettingKey(key), environmentID))
	}
	return scanApplicationSetting(q.QueryRowContext(ctx, `
		SELECT application_id, COALESCE(environment_id, ''), key, value::text, COALESCE(updated_by, ''), updated_at
		FROM application_settings
		WHERE application_id = $1 AND key = $2 AND environment_id IS NULL
		FOR UPDATE
	`, appID, normalizeSettingKey(key)))
}
