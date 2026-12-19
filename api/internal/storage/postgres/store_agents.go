package postgres

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// agentSelect reads agents (g) of the organization's live applications.
const agentSelect = `
	SELECT g.id, g.application_id, g.environment_id, g.hostname, COALESCE(g.alias, ''), g.runtime, g.version, g.status,
		g.last_seen_at, g.created_at, g.ignored_at, COALESCE(g.labels->'runtime_state', 'null'::jsonb)::text
	FROM agents g
	JOIN applications a ON a.id = g.application_id
	WHERE a.organization_id = $1 AND a.deleted_at IS NULL`

// ListAgents reads the agents, their assignments and the minimum version in
// one snapshot, so every view is derived from the same state.
func (s *Store) ListAgents(ctx context.Context, query control.AgentQuery) (control.AgentPage, error) {
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.AgentPage{}, err
	}
	defer rollback(tx)
	where, args := query.Scope.PostgreSQL("g.application_id", nil, []any{s.organizationID})
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		where = append(where, fmt.Sprintf("g.application_id = $%d", len(args)))
	}
	if query.EnvironmentID != "" {
		args = append(args, query.EnvironmentID)
		where = append(where, fmt.Sprintf("g.environment_id = $%d", len(args)))
	}
	if !query.IncludeIgnored {
		where = append(where, "g.ignored_at IS NULL")
	}
	sqlQuery := agentSelect
	for _, clause := range where {
		sqlQuery += " AND " + clause
	}
	rows, err := tx.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return control.AgentPage{}, err
	}
	var agents []control.Agent
	for rows.Next() {
		agent, err := scanAgent(rows)
		if err != nil {
			rows.Close()
			return control.AgentPage{}, err
		}
		agents = append(agents, agent)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return control.AgentPage{}, err
	}
	fleet, current, err := s.agentContext(ctx, tx)
	if err != nil {
		return control.AgentPage{}, err
	}
	views := make([]control.AgentView, 0, len(agents))
	for _, agent := range agents {
		if agent.Effective, err = current.Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID); err != nil {
			return control.AgentPage{}, err
		}
		views = append(views, fleet.View(agent))
	}
	return control.PageAgents(views, query), nil
}

func (s *Store) GetAgent(ctx context.Context, agentID string) (control.AgentView, error) {
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.AgentView{}, err
	}
	defer rollback(tx)
	return s.agentView(ctx, tx, agentID)
}

func (s *Store) agentView(ctx context.Context, q queryer, agentID string) (control.AgentView, error) {
	agent, err := scanAgent(q.QueryRowContext(ctx, agentSelect+` AND g.id = $2`, s.organizationID, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return control.AgentView{}, control.ErrNotFound
	}
	if err != nil {
		return control.AgentView{}, err
	}
	fleet, current, err := s.agentContext(ctx, q)
	if err != nil {
		return control.AgentView{}, err
	}
	if agent.Effective, err = current.Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID); err != nil {
		return control.AgentView{}, err
	}
	return fleet.View(agent), nil
}

// agentContext reads what agent views are derived from besides the agents.
func (s *Store) agentContext(ctx context.Context, q queryer) (control.AgentFleet, control.Assignments, error) {
	fleet := control.AgentFleet{Now: s.now().UTC(), OfflineTTL: s.offlineTTL()}
	err := q.QueryRowContext(ctx, `SELECT COALESCE(value->>'version', '') FROM system_settings WHERE key = $1`, control.AgentMinimumVersionKey).Scan(&fleet.MinimumVersion)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return control.AgentFleet{}, nil, err
	}
	current, err := s.currentAssignments(ctx, q)
	return fleet, current, err
}

func (s *Store) UpdateAgent(ctx context.Context, actorID string, agentID string, patch control.AgentPatch) (control.AgentView, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AgentView{}, err
	}
	defer rollback(tx)
	var alias sql.NullString
	details := map[string]any{}
	if patch.Alias != nil {
		alias = sql.NullString{String: strings.TrimSpace(*patch.Alias), Valid: true}
		details["alias"] = alias.String
	}
	var ignored sql.NullBool
	if patch.Ignored != nil {
		ignored = sql.NullBool{Bool: *patch.Ignored, Valid: true}
		details["ignored"] = *patch.Ignored
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE agents g
		SET alias = COALESCE($3, g.alias),
			ignored_at = CASE WHEN $4::boolean IS NULL THEN g.ignored_at WHEN $4::boolean THEN COALESCE(g.ignored_at, $5) END,
			updated_at = $5
		FROM applications a
		WHERE g.id = $2 AND a.id = g.application_id AND a.organization_id = $1 AND a.deleted_at IS NULL
	`, s.organizationID, agentID, alias, ignored, s.now().UTC())
	if err != nil {
		return control.AgentView{}, mapConstraintError(err)
	}
	if changed, err := result.RowsAffected(); err != nil || changed == 0 {
		return control.AgentView{}, cmp.Or(err, control.ErrNotFound)
	}
	if err := s.audit(ctx, tx, actorID, "agent.update", agentID, details); err != nil {
		return control.AgentView{}, err
	}
	view, err := s.agentView(ctx, tx, agentID)
	if err != nil {
		return control.AgentView{}, err
	}
	return view, tx.Commit()
}

// DeleteAgents deletes the agents of live applications among ids and reports
// them, in the order asked.
func (s *Store) DeleteAgents(ctx context.Context, actorID string, agentIDs []string) (control.AgentBatchOperationReport, error) {
	ids := control.NormalizeAgentIDs(agentIDs)
	if len(ids) == 0 {
		return control.AgentBatchOperationReport{}, control.InvalidField("/ids", control.FieldTooShort, "must name at least one agent")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	defer rollback(tx)
	rows, err := tx.QueryContext(ctx, `
		DELETE FROM agents g
		USING applications a
		WHERE g.id = ANY($2::text[]) AND a.id = g.application_id AND a.organization_id = $1 AND a.deleted_at IS NULL
		RETURNING g.id
	`, s.organizationID, ids)
	if err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	gone := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return control.AgentBatchOperationReport{}, err
		}
		gone[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	deleted := slices.DeleteFunc(ids, func(id string) bool { return !gone[id] })
	if len(deleted) > 0 {
		if err := s.audit(ctx, tx, actorID, "agent.delete", "agents", map[string]any{"ids": deleted, "count": len(deleted)}); err != nil {
			return control.AgentBatchOperationReport{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return control.AgentBatchOperationReport{}, err
	}
	return control.AgentBatchOperationReport{IDs: deleted, Count: len(deleted)}, nil
}

func (s *Store) RegisterAgent(ctx context.Context, appID string, appSecret string, input control.Agent) (control.Agent, error) {
	var storedSecretHash string
	if err := s.db.QueryRowContext(ctx, `
		SELECT secret_hash
		FROM applications
		WHERE id = $1 AND deleted_at IS NULL
	`, appID).Scan(&storedSecretHash); err != nil {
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
	exists, err := rowExists(ctx, s.db, `SELECT 1 FROM environments WHERE id = $1 AND application_id = $2`, input.EnvironmentID, appID)
	if err != nil {
		return control.Agent{}, err
	}
	if !exists {
		return control.Agent{}, control.ErrNotFound
	}
	agent := input
	agent.ID = control.NewID("agt")
	agent.ApplicationID = appID
	agent.Status = "online"
	agent.LastSeenAt = s.now().UTC()
	agent.RegisteredAt = agent.LastSeenAt
	if strings.TrimSpace(agent.Runtime) == "" {
		agent.Runtime = "java"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Agent{}, err
	}
	defer rollback(tx)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $8)
	`, agent.ID, agent.ApplicationID, agent.EnvironmentID, agent.Hostname, agent.Runtime, agent.Version, agent.Status, agent.LastSeenAt); err != nil {
		return control.Agent{}, mapConstraintError(err)
	}
	chain, err := s.chainAssignments(ctx, tx, agent.ApplicationID, agent.EnvironmentID)
	if err != nil {
		return control.Agent{}, err
	}
	if agent.Effective, err = chain.Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID); err != nil {
		return control.Agent{}, err
	}
	if err := s.audit(ctx, tx, "agent", "agent.register", agent.ID, map[string]any{"application_id": appID, "version": agent.Version}); err != nil {
		return control.Agent{}, err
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
		WHERE id = $1 AND deleted_at IS NULL
	`, appID).Scan(&storedSecretHash); err != nil {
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
			WHERE id = $1
		`, agentID).Scan(&agentAppID, &agentEnvID); err != nil {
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

// HeartbeatAgent records a heartbeat, then resolves the agent's policy in
// one statement.
func (s *Store) HeartbeatAgent(ctx context.Context, agentID string, status string, runtimeState ...*control.AgentRuntimeState) (control.Agent, error) {
	status, err := control.NormalizeReportedStatus(status)
	if err != nil {
		return control.Agent{}, err
	}
	var stateJSON sql.NullString
	if len(runtimeState) > 0 && runtimeState[0] != nil {
		encoded, err := json.Marshal(runtimeState[0])
		if err != nil {
			return control.Agent{}, err
		}
		stateJSON = sql.NullString{String: string(encoded), Valid: true}
	}
	agent, err := scanAgent(s.db.QueryRowContext(ctx, `
		UPDATE agents
		SET status = $2,
			last_seen_at = $3,
			updated_at = $3,
			labels = CASE WHEN $4::jsonb IS NULL THEN labels ELSE COALESCE(labels, '{}'::jsonb) || jsonb_build_object('runtime_state', $4::jsonb) END
		WHERE id = $1
		RETURNING id, application_id, environment_id, hostname, COALESCE(alias, ''), runtime, version, status, last_seen_at,
			created_at, ignored_at, COALESCE(labels->'runtime_state', 'null'::jsonb)::text
	`, agentID, status, s.now().UTC(), stateJSON))
	if errors.Is(err, sql.ErrNoRows) {
		return control.Agent{}, control.ErrAgentNotFound
	}
	if err != nil {
		return control.Agent{}, mapConstraintError(err)
	}
	chain, err := s.chainAssignments(ctx, s.db, agent.ApplicationID, agent.EnvironmentID)
	if err != nil {
		return control.Agent{}, err
	}
	agent.Effective, err = chain.Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID)
	return agent, err
}

// GetAgentPolicy resolves the agent's policy and reads the version it
// selects in one snapshot.
func (s *Store) GetAgentPolicy(ctx context.Context, agentID string) (control.AgentPolicy, error) {
	tx, err := s.db.BeginTx(ctx, readSnapshot)
	if err != nil {
		return control.AgentPolicy{}, err
	}
	defer rollback(tx)
	var appID, envID string
	err = tx.QueryRowContext(ctx, `
		SELECT g.application_id, g.environment_id
		FROM agents g JOIN applications a ON a.id = g.application_id
		WHERE g.id = $1 AND a.deleted_at IS NULL
	`, agentID).Scan(&appID, &envID)
	if errors.Is(err, sql.ErrNoRows) {
		return control.AgentPolicy{}, control.ErrAgentNotFound
	}
	if err != nil {
		return control.AgentPolicy{}, err
	}
	chain, err := s.chainAssignments(ctx, tx, appID, envID)
	if err != nil {
		return control.AgentPolicy{}, err
	}
	effective, err := chain.Resolve(agentID, appID, envID)
	if err != nil {
		return control.AgentPolicy{}, err
	}
	var document control.AgentPolicy
	if effective != nil {
		version, err := s.policyVersion(ctx, tx, effective.PolicyID, effective.Version)
		if errors.Is(err, control.ErrNotFound) {
			return control.AgentPolicy{}, control.ErrInconsistentAssignment
		}
		if err != nil {
			return control.AgentPolicy{}, err
		}
		document = control.AgentPolicy{PolicyID: effective.PolicyID, Version: effective.Version, Rules: version.Rules, CreatedAt: version.CreatedAt, AssignedAt: effective.AssignedAt}
	}
	if err := tx.Commit(); err != nil {
		return control.AgentPolicy{}, err
	}
	if document.Config, err = s.ResolveApplicationConfig(ctx, appID, envID); err != nil {
		return control.AgentPolicy{}, err
	}
	return document, nil
}

func (s *Store) agentEnvironmentID(ctx context.Context, agentID string) (string, error) {
	var environmentID string
	if err := s.db.QueryRowContext(ctx, `SELECT environment_id FROM agents WHERE id = $1`, agentID).Scan(&environmentID); err != nil {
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
		&agent.RegisteredAt,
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
