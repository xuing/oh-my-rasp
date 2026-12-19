package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) ListAgents(ctx context.Context, queries ...control.AgentQuery) ([]control.Agent, error) {
	query := control.NormalizeAgentQuery(first(queries))
	sqlQuery := `
		SELECT id, application_id, environment_id, hostname, COALESCE(alias, ''), runtime, version, status, last_seen_at,
			COALESCE(policy_id, ''), COALESCE(policy_version, 0), ignored_at, COALESCE(labels->'runtime_state', 'null'::jsonb)::text
		FROM agents
	`
	where, args := query.Scope.PostgreSQL("application_id", []string{liveApplicationOf("agents", 1)}, []any{s.organizationID})
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		where = append(where, fmt.Sprintf("application_id = $%d", len(args)))
	}
	if query.EnvironmentID != "" {
		args = append(args, query.EnvironmentID)
		where = append(where, fmt.Sprintf("environment_id = $%d", len(args)))
	}
	if len(where) > 0 {
		sqlQuery += " WHERE " + strings.Join(where, " AND ")
	}
	sqlQuery += " ORDER BY last_seen_at DESC"
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.now().UTC()
	offlineTTL := s.offlineTTL()
	var agents []control.Agent
	for rows.Next() {
		agent, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		agent.Status = control.EffectiveAgentStatus(agent.Status, agent.LastSeenAt, now, offlineTTL)
		agents = append(agents, agent)
	}
	return agents, rows.Err()
}

func (s *Store) UpdateAgentAlias(ctx context.Context, actorID string, agentID string, alias string) (control.Agent, error) {
	alias = strings.TrimSpace(alias)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Agent{}, err
	}
	defer rollback(tx)
	row := tx.QueryRowContext(ctx, `
		UPDATE agents
		SET alias = $2, updated_at = $3
		WHERE id = $1 AND `+liveApplicationOf("agents", 4)+`
		RETURNING id, application_id, environment_id, hostname, COALESCE(alias, ''), runtime, version, status, last_seen_at,
			COALESCE(policy_id, ''), COALESCE(policy_version, 0), ignored_at, COALESCE(labels->'runtime_state', 'null'::jsonb)::text
	`, agentID, alias, s.now().UTC(), s.organizationID)
	agent, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.Agent{}, control.ErrNotFound
	}
	if err != nil {
		return control.Agent{}, err
	}
	if err := s.audit(ctx, tx, actorID, "agent.alias.update", agentID, map[string]any{"alias": alias}); err != nil {
		return control.Agent{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Agent{}, err
	}
	return agent, nil
}

func (s *Store) SetAgentIgnored(ctx context.Context, actorID string, agentID string, ignored bool) (control.Agent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Agent{}, err
	}
	defer rollback(tx)
	var ignoredAt any
	if ignored {
		ignoredAt = s.now().UTC()
	}
	row := tx.QueryRowContext(ctx, `
		UPDATE agents
		SET ignored_at = $2, updated_at = $3
		WHERE id = $1 AND `+liveApplicationOf("agents", 4)+`
		RETURNING id, application_id, environment_id, hostname, COALESCE(alias, ''), runtime, version, status, last_seen_at,
			COALESCE(policy_id, ''), COALESCE(policy_version, 0), ignored_at, COALESCE(labels->'runtime_state', 'null'::jsonb)::text
	`, agentID, ignoredAt, s.now().UTC(), s.organizationID)
	agent, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.Agent{}, control.ErrNotFound
	}
	if err != nil {
		return control.Agent{}, err
	}
	if err := s.audit(ctx, tx, actorID, "agent.ignore.update", agentID, map[string]any{"ignored": ignored}); err != nil {
		return control.Agent{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Agent{}, err
	}
	return agent, nil
}

func (s *Store) DeleteAgents(ctx context.Context, actorID string, agentIDs []string) (control.AgentBatchOperationReport, error) {
	ids := control.NormalizeAgentIDs(agentIDs)
	if len(ids) == 0 {
		return control.AgentBatchOperationReport{}, fmt.Errorf("%w: agent ids are required", control.ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	defer rollback(tx)
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for i, id := range ids {
		placeholders = append(placeholders, fmt.Sprintf("$%d", i+1))
		args = append(args, id)
	}
	args = append(args, s.organizationID)
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
		DELETE FROM agents
		WHERE id IN (%s) AND `+liveApplicationOf("agents", len(args))+`
		RETURNING id
	`, strings.Join(placeholders, ",")), args...)
	if err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	defer rows.Close()
	deleted := make([]string, 0, len(ids))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return control.AgentBatchOperationReport{}, err
		}
		deleted = append(deleted, id)
	}
	if err := rows.Err(); err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	if len(deleted) == 0 {
		return control.AgentBatchOperationReport{}, control.ErrNotFound
	}
	if err := s.audit(ctx, tx, actorID, "agent.delete", "agents", map[string]any{"ids": deleted, "count": len(deleted)}); err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	return control.AgentBatchOperationReport{IDs: deleted, Count: len(deleted)}, nil
}

// RegisterAgent holds the application row FOR SHARE until it commits, so an
// environment or application deletion in flight finishes first (the lookups
// below then fail cleanly) and one that starts later waits for the insert.
func (s *Store) RegisterAgent(ctx context.Context, appID string, appSecret string, input control.Agent) (control.Agent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Agent{}, err
	}
	defer rollback(tx)
	var storedSecretHash string
	var appPolicyID string
	var appPolicyVersion int
	if err := tx.QueryRowContext(ctx, `
		SELECT secret_hash, COALESCE(policy_id, ''), COALESCE(policy_version, 0)
		FROM applications
		WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL
		FOR SHARE
	`, appID, s.organizationID).Scan(&storedSecretHash, &appPolicyID, &appPolicyVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.Agent{}, control.ErrUnauthorized
		}
		return control.Agent{}, err
	}
	if storedSecretHash != hashSecret(appSecret) {
		return control.Agent{}, control.ErrUnauthorized
	}
	if err := control.ValidateAgentRegistration(input); err != nil {
		return control.Agent{}, err
	}
	var envPolicyID string
	var envPolicyVersion int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(policy_id, ''), COALESCE(policy_version, 0)
		FROM environments
		WHERE id = $1 AND application_id = $2
	`, input.EnvironmentID, appID).Scan(&envPolicyID, &envPolicyVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.Agent{}, control.ErrNotFound
		}
		return control.Agent{}, err
	}
	var orgPolicyID string
	var orgPolicyVersion int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(policy_id, ''), COALESCE(policy_version, 0)
		FROM organizations
		WHERE id = $1
	`, s.organizationID).Scan(&orgPolicyID, &orgPolicyVersion); err != nil {
		return control.Agent{}, err
	}
	agent := input
	agent.ID = control.NewID("agt")
	agent.ApplicationID = appID
	if envPolicyID != "" && envPolicyVersion > 0 {
		agent.PolicyID = envPolicyID
		agent.PolicyVersion = envPolicyVersion
	} else if appPolicyID != "" && appPolicyVersion > 0 {
		agent.PolicyID = appPolicyID
		agent.PolicyVersion = appPolicyVersion
	} else if orgPolicyID != "" && orgPolicyVersion > 0 {
		agent.PolicyID = orgPolicyID
		agent.PolicyVersion = orgPolicyVersion
	}
	agent.Status = "online"
	agent.LastSeenAt = s.now().UTC()
	if strings.TrimSpace(agent.Runtime) == "" {
		agent.Runtime = "java"
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at, policy_id, policy_version, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, 0), $8, $8)
	`, agent.ID, agent.ApplicationID, agent.EnvironmentID, agent.Hostname, agent.Runtime, agent.Version, agent.Status, agent.LastSeenAt, agent.PolicyID, agent.PolicyVersion); err != nil {
		return control.Agent{}, mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, "agent", "agent.register", agent.ID, map[string]any{"application_id": appID, "version": agent.Version}); err != nil {
		return control.Agent{}, mapConstraintError(err)
	}
	if err := tx.Commit(); err != nil {
		return control.Agent{}, err
	}
	return agent, nil
}

func (s *Store) AuthorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) error {
	var storedSecretHash string
	if err := s.db.QueryRowContext(ctx, `
		SELECT secret_hash
		FROM applications
		WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL
	`, appID, s.organizationID).Scan(&storedSecretHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.ErrUnauthorized
		}
		return err
	}
	if storedSecretHash != hashSecret(appSecret) {
		return control.ErrUnauthorized
	}
	if environmentID != "" {
		exists, err := rowExists(ctx, s.db, `
			SELECT 1
			FROM environments
			WHERE id = $1 AND application_id = $2
		`, environmentID, appID)
		if err != nil {
			return err
		}
		if !exists {
			return control.ErrUnauthorized
		}
	}
	if agentID != "" {
		var agentAppID string
		var agentEnvID string
		if err := s.db.QueryRowContext(ctx, `
			SELECT application_id, environment_id
			FROM agents
			WHERE id = $1 AND `+liveApplicationOf("agents", 2)+`
		`, agentID, s.organizationID).Scan(&agentAppID, &agentEnvID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return control.ErrAgentNotFound
			}
			return err
		}
		if agentAppID != appID {
			return control.ErrUnauthorized
		}
		if environmentID != "" && agentEnvID != environmentID {
			return control.ErrUnauthorized
		}
	}
	return nil
}

func (s *Store) HeartbeatAgent(ctx context.Context, agentID string, status string, runtimeState ...*control.AgentRuntimeState) (control.Agent, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = "online"
	}
	var row *sql.Row
	if len(runtimeState) > 0 && runtimeState[0] != nil {
		stateJSON, err := json.Marshal(runtimeState[0])
		if err != nil {
			return control.Agent{}, err
		}
		row = s.db.QueryRowContext(ctx, `
			UPDATE agents
			SET status = $2,
				last_seen_at = $3,
				updated_at = $3,
				labels = COALESCE(labels, '{}'::jsonb) || jsonb_build_object('runtime_state', $4::jsonb)
			WHERE id = $1 AND `+liveApplicationOf("agents", 5)+`
			RETURNING id, application_id, environment_id, hostname, COALESCE(alias, ''), runtime, version, status, last_seen_at,
				COALESCE(policy_id, ''), COALESCE(policy_version, 0), ignored_at, COALESCE(labels->'runtime_state', 'null'::jsonb)::text
		`, agentID, status, s.now().UTC(), string(stateJSON), s.organizationID)
	} else {
		row = s.db.QueryRowContext(ctx, `
			UPDATE agents
			SET status = $2, last_seen_at = $3, updated_at = $3
			WHERE id = $1 AND `+liveApplicationOf("agents", 4)+`
			RETURNING id, application_id, environment_id, hostname, COALESCE(alias, ''), runtime, version, status, last_seen_at,
				COALESCE(policy_id, ''), COALESCE(policy_version, 0), ignored_at, COALESCE(labels->'runtime_state', 'null'::jsonb)::text
		`, agentID, status, s.now().UTC(), s.organizationID)
	}
	agent, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.Agent{}, control.ErrAgentNotFound
	}
	if err != nil {
		return control.Agent{}, err
	}
	return agent, nil
}

func (s *Store) GetAgentPolicy(ctx context.Context, agentID string) (control.PolicyVersion, error) {
	// cacheEpoch stays empty when the cache is absent or unreachable; nothing
	// is written back in that case.
	var cacheEpoch string
	if s.agentPolicyCache != nil {
		policy, epoch, found, err := s.agentPolicyCache.GetAgentPolicy(ctx, agentID)
		if err == nil {
			if found && policy.Config != nil {
				sanitizeCachedPolicy(&policy)
				return policy, nil
			}
			cacheEpoch = epoch
		}
	}
	cachePolicy := func(policy control.PolicyVersion) {
		if cacheEpoch != "" {
			_ = s.agentPolicyCache.SetAgentPolicy(ctx, agentID, cacheEpoch, policy, time.Minute)
		}
	}
	var policyID string
	var policyVersion int
	var applicationID string
	var environmentID string
	if err := s.db.QueryRowContext(ctx, `
		SELECT application_id, environment_id, COALESCE(policy_id, ''), COALESCE(policy_version, 0)
		FROM agents
		WHERE id = $1 AND `+liveApplicationOf("agents", 2)+`
	`, agentID, s.organizationID).Scan(&applicationID, &environmentID, &policyID, &policyVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return control.PolicyVersion{}, control.ErrNotFound
		}
		return control.PolicyVersion{}, err
	}
	config, err := s.ResolveApplicationConfig(ctx, applicationID, environmentID)
	if err != nil {
		return control.PolicyVersion{}, err
	}
	if policyID == "" || policyVersion == 0 {
		if err := s.db.QueryRowContext(ctx, `
			SELECT COALESCE(policy_id, ''), COALESCE(policy_version, 0)
			FROM organizations
			WHERE id = $1
		`, s.organizationID).Scan(&policyID, &policyVersion); err != nil {
			return control.PolicyVersion{}, err
		}
	}
	if policyID == "" || policyVersion == 0 {
		empty := control.PolicyVersion{Version: 0, Status: "empty", Rules: []control.Rule{}, Config: &config}
		cachePolicy(empty)
		return empty, nil
	}
	version, err := s.activePolicyVersion(ctx, policyID, policyVersion)
	if errors.Is(err, sql.ErrNoRows) {
		empty := control.PolicyVersion{Version: 0, Status: "empty", Rules: []control.Rule{}, Config: &config}
		cachePolicy(empty)
		return empty, nil
	}
	if err == nil {
		version.Config = &config
	}
	if err == nil {
		cachePolicy(version)
	}
	return version, err
}

func (s *Store) agentEnvironmentID(ctx context.Context, agentID string) (string, error) {
	var environmentID string
	if err := s.db.QueryRowContext(ctx, `SELECT environment_id FROM agents WHERE id = $1 AND `+liveApplicationOf("agents", 2), agentID, s.organizationID).Scan(&environmentID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", control.ErrNotFound
		}
		return "", err
	}
	return environmentID, nil
}

func scanAgent(row interface {
	Scan(...any) error
}) (control.Agent, error) {
	var agent control.Agent
	var ignoredAt sql.NullTime
	var runtimeStateJSON sql.NullString
	err := row.Scan(
		&agent.ID,
		&agent.ApplicationID,
		&agent.EnvironmentID,
		&agent.Hostname,
		&agent.Alias,
		&agent.Runtime,
		&agent.Version,
		&agent.Status,
		&agent.LastSeenAt,
		&agent.PolicyID,
		&agent.PolicyVersion,
		&ignoredAt,
		&runtimeStateJSON,
	)
	if ignoredAt.Valid {
		agent.IgnoredAt = ignoredAt.Time
	}
	if err == nil && runtimeStateJSON.Valid {
		trimmed := strings.TrimSpace(runtimeStateJSON.String)
		if trimmed != "" && trimmed != "null" && trimmed != "{}" {
			var state control.AgentRuntimeState
			if unmarshalErr := json.Unmarshal([]byte(trimmed), &state); unmarshalErr == nil {
				agent.RuntimeState = &state
			}
		}
	}
	return agent, err
}
