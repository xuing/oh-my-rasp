package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) ListPolicies(ctx context.Context) ([]control.PolicySet, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id
		FROM policies
		WHERE organization_id = $1
		ORDER BY name
	`, s.organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	policies := make([]control.PolicySet, 0, len(ids))
	for _, id := range ids {
		policy, err := s.policyByID(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		policies = append(policies, policy)
	}
	return policies, nil
}

func (s *Store) CreatePolicy(ctx context.Context, actorID string, input control.PolicySet) (control.PolicySet, error) {
	if strings.TrimSpace(input.Name) == "" {
		return control.PolicySet{}, fmt.Errorf("%w: policy name is required", control.ErrInvalid)
	}
	policy := control.PolicySet{
		ID: control.NewID("pol"), ApplicationID: input.ApplicationID,
		Name:        strings.TrimSpace(input.Name),
		Description: input.Description,
		CreatedAt:   s.now().UTC(),
		Versions:    []control.PolicyVersion{},
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rollback(tx)
	if err := s.requireApplication(ctx, tx, input.ApplicationID); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policies (id, organization_id, name, description, created_at, updated_at, application_id)
		VALUES ($1, $2, $3, $4, $5, $5, NULLIF($6,''))
	`, policy.ID, s.organizationID, policy.Name, policy.Description, policy.CreatedAt, policy.ApplicationID); err != nil {
		return control.PolicySet{}, mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, actorID, "policy.create", policy.ID, map[string]any{"name": policy.Name}); err != nil {
		return control.PolicySet{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.PolicySet{}, err
	}
	return policy, nil
}

func (s *Store) AddPolicyVersion(ctx context.Context, actorID string, policyID string, rules []control.Rule) (control.PolicySet, error) {
	rulesJSON, err := encodePolicyRules(rules)
	if err != nil {
		return control.PolicySet{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rollback(tx)
	exists, err := rowExists(ctx, tx, `SELECT 1 FROM policies WHERE id = $1 AND organization_id = $2`, policyID, s.organizationID)
	if err != nil {
		return control.PolicySet{}, err
	}
	if !exists {
		return control.PolicySet{}, control.ErrNotFound
	}
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE policy_id = $1`, policyID).Scan(&version); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policy_versions (policy_id, version, status, rules, canary_percent, created_by, created_at)
		VALUES ($1, $2, 'draft', $3::jsonb, 0, $4, $5)
	`, policyID, version, string(rulesJSON), nullIfEmpty(actorID), s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.version.create", policyID, map[string]any{"version": version}); err != nil {
		return control.PolicySet{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.PolicySet{}, err
	}
	if s.agentPolicyCache != nil {
		_ = s.agentPolicyCache.InvalidateAgentPolicies(ctx)
	}
	return s.policyByID(ctx, s.db, policyID)
}

func (s *Store) UpdatePolicyVersionRules(ctx context.Context, actorID string, policyID string, version int, rules []control.Rule) (control.PolicySet, error) {
	if version <= 0 {
		return control.PolicySet{}, fmt.Errorf("%w: policy version must be positive", control.ErrInvalid)
	}
	rulesJSON, err := encodePolicyRules(rules)
	if err != nil {
		return control.PolicySet{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rollback(tx)
	var status string
	err = tx.QueryRowContext(ctx, `
		SELECT pv.status
		FROM policy_versions pv
		JOIN policies p ON p.id = pv.policy_id
		WHERE pv.policy_id = $1 AND pv.version = $2 AND p.organization_id = $3
		FOR UPDATE
	`, policyID, version, s.organizationID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicySet{}, control.ErrNotFound
	}
	if err != nil {
		return control.PolicySet{}, err
	}
	if status != "draft" {
		return control.PolicySet{}, fmt.Errorf("%w: only draft policy versions can be edited", control.ErrInvalid)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_versions
		SET rules = $3::jsonb
		WHERE policy_id = $1 AND version = $2
	`, policyID, version, string(rulesJSON)); err != nil {
		return control.PolicySet{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.version.update", policyID, map[string]any{"version": version, "rule_count": len(rules)}); err != nil {
		return control.PolicySet{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.PolicySet{}, err
	}
	return s.policyByID(ctx, s.db, policyID)
}

func (s *Store) RestoreDefaultPolicy(ctx context.Context, actorID string, policyID string) (control.PolicySet, error) {
	rules := control.DefaultPolicyRules()
	rulesJSON, err := encodePolicyRules(rules)
	if err != nil {
		return control.PolicySet{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rollback(tx)
	exists, err := rowExists(ctx, tx, `SELECT 1 FROM policies WHERE id = $1 AND organization_id = $2`, policyID, s.organizationID)
	if err != nil {
		return control.PolicySet{}, err
	}
	if !exists {
		return control.PolicySet{}, control.ErrNotFound
	}
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) + 1 FROM policy_versions WHERE policy_id = $1`, policyID).Scan(&version); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO policy_versions (policy_id, version, status, rules, canary_percent, created_by, created_at)
		VALUES ($1, $2, 'draft', $3::jsonb, 0, $4, $5)
	`, policyID, version, string(rulesJSON), nullIfEmpty(actorID), s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.restore_default", policyID, map[string]any{"version": version, "rule_count": len(rules)}); err != nil {
		return control.PolicySet{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.PolicySet{}, err
	}
	if s.agentPolicyCache != nil {
		_ = s.agentPolicyCache.InvalidateAgentPolicies(ctx)
	}
	return s.policyByID(ctx, s.db, policyID)
}

func encodePolicyRules(rules []control.Rule) ([]byte, error) {
	if validation := control.ValidateRules(rules); !validation.Valid {
		return nil, fmt.Errorf("%w: %s", control.ErrInvalid, strings.Join(validation.Errors, "; "))
	}
	control.EnsureRuleIDs(rules)
	return json.Marshal(rules)
}

func (s *Store) ValidateRules(_ context.Context, rules []control.Rule) control.RuleValidation {
	return control.ValidateRules(rules)
}

func (s *Store) TestRule(_ context.Context, rule control.Rule, event control.SecurityEvent) control.RuleTestResult {
	return control.TestRule(rule, event)
}

func checkRolloutURISources(data []byte) error {
	var rules []control.Rule
	if err := json.Unmarshal(data, &rules); err != nil {
		return err
	}
	return control.CheckUnverifiedURISources(rules)
}

func (s *Store) RolloutPolicy(ctx context.Context, actorID string, policyID string, rollout control.PolicyRollout) (control.PolicySet, error) {
	if rollout.CanaryPercent < 0 || rollout.CanaryPercent > 100 {
		return control.PolicySet{}, fmt.Errorf("%w: canary percent must be between 0 and 100", control.ErrInvalid)
	}
	targetStatus := "active"
	if rollout.CanaryPercent < 100 {
		targetStatus = "canary"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rollback(tx)
	if err := s.validatePolicyRolloutScope(ctx, tx, &rollout); err != nil {
		return control.PolicySet{}, err
	}
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(application_id,'') FROM policies WHERE id=$1 AND organization_id=$2`, policyID, s.organizationID).Scan(&owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.PolicySet{}, control.ErrNotFound
		}
		return control.PolicySet{}, err
	}
	if owner != "" && owner != rollout.ApplicationID {
		return control.PolicySet{}, control.ErrForbidden
	}
	var rulesJSON []byte
	err = tx.QueryRowContext(ctx, `SELECT rules FROM policy_versions WHERE policy_id = $1 AND version = $2 FOR UPDATE`,
		policyID, rollout.Version).Scan(&rulesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicySet{}, control.ErrNotFound
	}
	if err != nil {
		return control.PolicySet{}, err
	}
	if err := checkRolloutURISources(rulesJSON); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_versions
		SET status = 'rolled_back'
		WHERE policy_id = $1 AND status IN ('active', 'canary') AND version <> $2
	`, policyID, rollout.Version); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_versions
		SET status = $3, canary_percent = $4, published_at = $5
		WHERE policy_id = $1 AND version = $2
	`, policyID, rollout.Version, targetStatus, rollout.CanaryPercent, s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if err := s.updatePolicyAssignmentScope(ctx, tx, policyID, rollout); err != nil {
		return control.PolicySet{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.rollout", policyID, policyRolloutAuditDetails(rollout)); err != nil {
		return control.PolicySet{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.PolicySet{}, err
	}
	if s.agentPolicyCache != nil {
		_ = s.agentPolicyCache.InvalidateAgentPolicies(ctx)
	}
	return s.policyByID(ctx, s.db, policyID)
}

func (s *Store) validatePolicyRolloutScope(ctx context.Context, q queryer, rollout *control.PolicyRollout) error {
	if rollout.EnvironmentID != "" {
		var environmentAppID string
		err := q.QueryRowContext(ctx, `
			SELECT application_id
			FROM environments
			WHERE id = $1
		`, rollout.EnvironmentID).Scan(&environmentAppID)
		if errors.Is(err, sql.ErrNoRows) {
			return control.ErrNotFound
		}
		if err != nil {
			return err
		}
		if rollout.ApplicationID != "" && rollout.ApplicationID != environmentAppID {
			return fmt.Errorf("%w: rollout environment does not belong to application", control.ErrInvalid)
		}
		rollout.ApplicationID = environmentAppID
	}
	return s.requireApplication(ctx, q, rollout.ApplicationID)
}

func (s *Store) requireApplication(ctx context.Context, q queryer, appID string) error {
	if appID != "" {
		exists, err := rowExists(ctx, q, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, appID, s.organizationID)
		if err != nil {
			return err
		}
		if !exists {
			return control.ErrNotFound
		}
	}
	return nil
}

func (s *Store) updatePolicyAssignmentScope(ctx context.Context, tx *sql.Tx, policyID string, rollout control.PolicyRollout) error {
	now := s.now().UTC()
	if rollout.EnvironmentID != "" {
		if _, err := tx.ExecContext(ctx, `
			UPDATE environments
			SET policy_id = $1, policy_version = $2, updated_at = $3
			WHERE id = $4
		`, policyID, rollout.Version, now, rollout.EnvironmentID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE agents
			SET policy_id = $1, policy_version = $2, updated_at = $3
			WHERE environment_id = $4
		`, policyID, rollout.Version, now, rollout.EnvironmentID)
		return err
	}
	if rollout.ApplicationID != "" {
		if _, err := tx.ExecContext(ctx, `
			UPDATE applications
			SET policy_id = $1, policy_version = $2, updated_at = $3
			WHERE id = $4
		`, policyID, rollout.Version, now, rollout.ApplicationID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE agents
			SET policy_id = $1, policy_version = $2, updated_at = $3
			WHERE application_id = $4
		`, policyID, rollout.Version, now, rollout.ApplicationID)
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organizations
		SET policy_id = $1, policy_version = $2
		WHERE id = $3
	`, policyID, rollout.Version, s.organizationID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE agents AS ag
		SET policy_id = $1, policy_version = $2, updated_at = $3
		FROM applications AS app
		WHERE ag.application_id = app.id
			AND app.organization_id = $4
			AND app.deleted_at IS NULL
			AND (app.policy_id IS NULL OR app.policy_id = '' OR COALESCE(app.policy_version, 0) <= 0)
			AND NOT EXISTS (
				SELECT 1
				FROM environments AS env
				WHERE env.id = ag.environment_id
					AND env.policy_id IS NOT NULL
					AND env.policy_id <> ''
					AND COALESCE(env.policy_version, 0) > 0
			)
	`, policyID, rollout.Version, now, s.organizationID)
	return err
}

func policyRolloutAuditDetails(rollout control.PolicyRollout) map[string]any {
	details := map[string]any{"version": rollout.Version, "canary_percent": rollout.CanaryPercent}
	if rollout.ApplicationID != "" {
		details["application_id"] = rollout.ApplicationID
	}
	if rollout.EnvironmentID != "" {
		details["environment_id"] = rollout.EnvironmentID
	}
	return details
}

func (s *Store) RollbackPolicy(ctx context.Context, actorID string, policyID string) (control.PolicySet, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rollback(tx)
	var activeVersion int
	err = tx.QueryRowContext(ctx, `
		SELECT version
		FROM policy_versions
		WHERE policy_id = $1 AND status IN ('active', 'canary')
		ORDER BY published_at DESC NULLS LAST, version DESC
		LIMIT 1
	`, policyID).Scan(&activeVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicySet{}, control.ErrNotFound
	}
	if err != nil {
		return control.PolicySet{}, err
	}
	var targetVersion int
	var rulesJSON []byte
	err = tx.QueryRowContext(ctx, `
		SELECT version, rules
		FROM policy_versions
		WHERE policy_id = $1 AND version < $2
		ORDER BY version DESC
		LIMIT 1 FOR UPDATE
	`, policyID, activeVersion).Scan(&targetVersion, &rulesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicySet{}, control.ErrNotFound
	}
	if err != nil {
		return control.PolicySet{}, err
	}
	if err := checkRolloutURISources(rulesJSON); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_versions
		SET status = 'rolled_back'
		WHERE policy_id = $1 AND status IN ('active', 'canary')
	`, policyID); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_versions
		SET status = 'active', canary_percent = 100, published_at = $3
		WHERE policy_id = $1 AND version = $2
	`, policyID, targetVersion, s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE agents
		SET policy_id = $1, policy_version = $2, updated_at = $3
		WHERE policy_id = $1
	`, policyID, targetVersion, s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE applications
		SET policy_version = $2, updated_at = $3
		WHERE policy_id = $1
	`, policyID, targetVersion, s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE environments
		SET policy_version = $2, updated_at = $3
		WHERE policy_id = $1
	`, policyID, targetVersion, s.now().UTC()); err != nil {
		return control.PolicySet{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organizations
		SET policy_version = $2
		WHERE policy_id = $1
	`, policyID, targetVersion); err != nil {
		return control.PolicySet{}, err
	}
	if err := s.audit(ctx, tx, actorID, "policy.rollback", policyID, map[string]any{"version": targetVersion}); err != nil {
		return control.PolicySet{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.PolicySet{}, err
	}
	if s.agentPolicyCache != nil {
		_ = s.agentPolicyCache.InvalidateAgentPolicies(ctx)
	}
	return s.policyByID(ctx, s.db, policyID)
}

func (s *Store) policyByID(ctx context.Context, q queryer, policyID string) (control.PolicySet, error) {
	var policy control.PolicySet
	err := q.QueryRowContext(ctx, `
		SELECT id, name, description, created_at, COALESCE(application_id, '')
		FROM policies
		WHERE id = $1 AND organization_id = $2
	`, policyID, s.organizationID).Scan(&policy.ID, &policy.Name, &policy.Description, &policy.CreatedAt, &policy.ApplicationID)
	if errors.Is(err, sql.ErrNoRows) {
		return control.PolicySet{}, control.ErrNotFound
	}
	if err != nil {
		return control.PolicySet{}, err
	}
	rows, err := q.QueryContext(ctx, `
		SELECT version, status, rules::text, canary_percent, created_at, published_at
		FROM policy_versions
		WHERE policy_id = $1
		ORDER BY version
	`, policyID)
	if err != nil {
		return control.PolicySet{}, err
	}
	defer rows.Close()
	for rows.Next() {
		version, err := scanPolicyVersion(rows)
		if err != nil {
			return control.PolicySet{}, err
		}
		policy.Versions = append(policy.Versions, version)
		if version.Status == "active" || version.Status == "canary" {
			active := version
			policy.Active = &active
		}
	}
	return policy, rows.Err()
}

func (s *Store) activePolicyVersion(ctx context.Context, policyID string, version int) (control.PolicyVersion, error) {
	args := []any{}
	query := `
		SELECT version, status, rules::text, canary_percent, created_at, published_at
		FROM policy_versions
	`
	if policyID != "" && version > 0 {
		query += ` WHERE policy_id = $1 AND version = $2`
		args = append(args, policyID, version)
	} else if policyID != "" {
		query += ` WHERE policy_id = $1 AND status IN ('active', 'canary')`
		args = append(args, policyID)
	} else {
		query += ` WHERE status IN ('active', 'canary')`
	}
	query += ` ORDER BY published_at DESC NULLS LAST, version DESC LIMIT 1`
	return scanPolicyVersion(s.db.QueryRowContext(ctx, query, args...))
}

func scanPolicyVersion(row interface {
	Scan(...any) error
}) (control.PolicyVersion, error) {
	var version control.PolicyVersion
	var rulesJSON string
	var publishedAt sql.NullTime
	err := row.Scan(&version.Version, &version.Status, &rulesJSON, &version.CanaryPercent, &version.CreatedAt, &publishedAt)
	if err != nil {
		return control.PolicyVersion{}, err
	}
	if err := json.Unmarshal([]byte(rulesJSON), &version.Rules); err != nil {
		return control.PolicyVersion{}, err
	}
	if publishedAt.Valid {
		version.PublishedAt = publishedAt.Time
	}
	return version, nil
}
