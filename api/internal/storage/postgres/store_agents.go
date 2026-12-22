package postgres

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// sqlArgs collects the arguments of a query built in pieces.
type sqlArgs []any

// add returns the placeholder of a new argument.
func (a *sqlArgs) add(value any) string {
	*a = append(*a, value)
	return fmt.Sprintf("$%d", len(*a))
}

// normalizedStatusSQL is control.NormalizedStatus in SQL: the report trimmed
// of ASCII whitespace (chr(11), the vertical tab, is \013: escape strings
// have no \v) and folded under the C collation, which folds ASCII only.
func normalizedStatusSQL(column string) string {
	return `lower(btrim(` + column + `, E' \t\r\n\f\013') COLLATE "C")`
}

// connectivitySQL is an agent's connectivity: offline when it reported so or
// its last heartbeat is older than cutoff, online otherwise.
func connectivitySQL(status string, lastSeen string, cutoff string) string {
	return `CASE WHEN ` + normalizedStatusSQL(status) + ` = 'offline' OR ` + lastSeen + ` < ` + cutoff + `::timestamptz THEN 'offline' ELSE 'online' END`
}

// agentColumns are what one agent view is read from.
const agentColumns = `revision, id, application_id, environment_id, hostname, alias, runtime, version, status, last_seen_at, created_at, ignored_at,
	runtime_state, connectivity, version_status, policy_status, inconsistent,
	COALESCE(assignment_id, ''), COALESCE(scope_kind, ''), assigned_at, COALESCE(effective_policy_id, ''), COALESCE(effective_policy_name, ''),
	COALESCE(effective_version, 0), COALESCE(rollout, ''), COALESCE(installed_policy_name, '')`

// agentFilter selects agents of live applications.
type agentFilter struct {
	control.AgentQuery
	scope tenancy.Scope
	id    string
}

// escapeLike makes text match itself in a LIKE pattern with ESCAPE '\'.
var escapeLike = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace

// agentViewsSQL builds the statement that derives every agent's views in the
// database: its connectivity and version status from its own row, its
// effective policy from the current assignments (nearest scope with a
// target, the canary bucket of the agent deciding between target and
// baseline), whether that policy is consistent, and its policy status.
// Every member of the filter that does not derive from assignments narrows
// the agents before they are resolved. It returns the common table
// expressions, ending in "classified", and the condition the policy statuses
// put on them.
func (s *Store) agentViewsSQL(filter agentFilter, fleet control.AgentFleet, args *sqlArgs) (string, string) {
	connectivity := connectivitySQL("g.status", "g.last_seen_at", args.add(fleet.Now.Add(-fleet.OfflineTTL)))
	minimum := control.VersionKey(fleet.MinimumVersion)
	minimumKey := args.add(sql.NullString{String: minimum, Valid: minimum != ""})
	versionStatus := `CASE WHEN g.version_key IS NULL OR ` + minimumKey + `::text IS NULL THEN 'unknown'
		WHEN g.version_key COLLATE "C" < ` + minimumKey + `::text THEN 'outdated' ELSE 'current' END`
	where := []string{"a.deleted_at IS NULL"}
	where, *args = filter.scope.PostgreSQL("g.application_id", where, *args)
	if filter.id != "" {
		where = append(where, "g.id = "+args.add(filter.id))
	}
	if filter.ApplicationID != "" {
		where = append(where, "g.application_id = "+args.add(filter.ApplicationID))
	}
	if filter.EnvironmentID != "" {
		where = append(where, "g.environment_id = "+args.add(filter.EnvironmentID))
	}
	if !filter.IncludeIgnored {
		where = append(where, "g.ignored_at IS NULL")
	}
	if term := control.AgentSearchTerm(filter.Search); term != "" {
		where = append(where, `g.search_key COLLATE "C" LIKE '%' || `+args.add(escapeLike(term))+` || '%' ESCAPE '\'`)
	}
	if filter.Connectivity != "" {
		where = append(where, connectivity+" = "+args.add(filter.Connectivity))
	}
	if len(filter.VersionStatuses) > 0 {
		where = append(where, "("+versionStatus+") = ANY("+args.add(filter.VersionStatuses)+"::text[])")
	}
	policy := "true"
	if len(filter.PolicyStatuses) > 0 {
		policy = "policy_status = ANY(" + args.add(filter.PolicyStatuses) + "::text[])"
	}
	return `
	WITH decided AS (
		SELECT g.revision, g.id, g.application_id, g.environment_id, g.hostname, COALESCE(g.alias, '') AS alias, g.runtime, g.version, g.status,
			g.last_seen_at, g.created_at, g.ignored_at, g.sort_key, g.labels->'runtime_state' AS state,
			` + connectivity + ` AS connectivity, ` + versionStatus + ` AS version_status,
			d.id AS assignment_id, d.scope_kind, d.created_at AS assigned_at, d.canary_percent,
			d.policy_id AS target_id, d.policy_version AS target_version,
			d.baseline_policy_id AS baseline_id, d.baseline_policy_version AS baseline_version,
			CASE WHEN d.id IS NULL THEN NULL WHEN d.canary_percent = 100 THEN 'full'
				WHEN ohmyrasp_canary_bucket(g.id) < d.canary_percent THEN 'canary' ELSE 'baseline' END AS rollout
		FROM agents g
		JOIN applications a ON a.id = g.application_id
		LEFT JOIN LATERAL (
			SELECT pa.id, pa.scope_kind, pa.created_at, pa.canary_percent, pa.policy_id, pa.policy_version,
				pa.baseline_policy_id, pa.baseline_policy_version
			FROM policy_assignments pa
			WHERE pa.superseded_at IS NULL AND pa.policy_id IS NOT NULL
				AND pa.scope_key IN ('environment:' || g.environment_id, 'application:' || g.application_id, 'installation')
			ORDER BY CASE pa.scope_kind WHEN 'environment' THEN 0 WHEN 'application' THEN 1 ELSE 2 END
			LIMIT 1
		) d ON true
		WHERE ` + strings.Join(where, " AND ") + `
	), classified AS (
		SELECT x.revision, x.id, x.application_id, x.environment_id, x.hostname, x.alias, x.runtime, x.version, x.status, x.last_seen_at, x.created_at,
			x.ignored_at, x.sort_key, COALESCE(x.state, 'null'::jsonb)::text AS runtime_state, x.connectivity, x.version_status,
			x.assignment_id, x.scope_kind, x.assigned_at, x.rollout,
			CASE WHEN x.rollout = 'baseline' THEN x.baseline_id ELSE x.target_id END AS effective_policy_id,
			CASE WHEN x.rollout = 'baseline' THEN x.baseline_version ELSE x.target_version END AS effective_version,
			p.name AS effective_policy_name, ip.name AS installed_policy_name,
			x.assignment_id IS NOT NULL AND (COALESCE(tv.rule_count, 0) = 0
				OR (x.canary_percent < 100 AND (x.baseline_id IS NULL OR COALESCE(bv.rule_count, 0) = 0))) AS inconsistent,
			CASE
				WHEN x.assignment_id IS NULL THEN 'unassigned'
				WHEN x.state->'control_write_refused' = 'true'::jsonb THEN 'refused'
				WHEN x.state->>'installed_policy_id' IS NULL THEN 'not_reported'
				WHEN x.state->>'installed_policy_id' = CASE WHEN x.rollout = 'baseline' THEN x.baseline_id ELSE x.target_id END
					AND x.state->>'installed_policy_version' = (CASE WHEN x.rollout = 'baseline' THEN x.baseline_version ELSE x.target_version END)::text THEN 'in_sync'
				ELSE 'drift'
			END AS policy_status
		FROM decided x
		LEFT JOIN policies p ON p.id = CASE WHEN x.rollout = 'baseline' THEN x.baseline_id ELSE x.target_id END
		` + reportedPolicyJoin("ip", "x.state->>'installed_policy_id'", "x.application_id") + `
		LEFT JOIN policy_versions tv ON tv.policy_id = x.target_id AND tv.version = x.target_version
		LEFT JOIN policy_versions bv ON bv.policy_id = x.baseline_id AND bv.version = x.baseline_version
	)
	`, policy
}

// reportedPolicyJoin joins, as alias, the policy an agent of applicationID
// reported by id. The id is the agent's word: one of another application's
// policy joins nothing, so that policy's name is not given away.
func reportedPolicyJoin(alias string, id string, applicationID string) string {
	return fmt.Sprintf("LEFT JOIN policies %[1]s ON %[1]s.id = %[2]s AND (%[1]s.application_id IS NULL OR %[1]s.application_id = %[3]s)", alias, id, applicationID)
}

// ListAgents reads one page of agent views, and how many agents match, in one
// snapshot. Matching, classification, ordering and paging happen in the
// database; only the page reaches Go.
func (s *Store) ListAgents(ctx context.Context, query control.AgentQuery) (control.AgentPage, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AgentPage, error) {
		views, total, err := s.agentViews(ctx, tx, agentFilter{AgentQuery: query, scope: tenancy.FromContext(ctx)}, true)
		return control.AgentPage{Items: views, Total: total}, err
	})
}

// FleetHealth counts what ListAgents lists for the query in one statement,
// so the counts describe one state of the fleet; like a paged list it fails
// when any agent the filter selects has an inconsistent assignment.
func (s *Store) FleetHealth(ctx context.Context, query control.AgentQuery) (control.FleetHealth, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.FleetHealth, error) {
		fleet, err := s.agentFleet(ctx, tx)
		if err != nil {
			return control.FleetHealth{}, err
		}
		var args sqlArgs
		statement, policy := s.agentViewsSQL(agentFilter{AgentQuery: query, scope: tenancy.FromContext(ctx)}, fleet, &args)
		var health control.FleetHealth
		var inconsistent bool
		if err := tx.QueryRowContext(ctx, statement+`
			SELECT count(*) FILTER (WHERE listed), count(*) FILTER (WHERE listed AND connectivity = 'online'),
				count(*) FILTER (WHERE listed AND version_status = 'outdated'),
				count(*) FILTER (WHERE listed AND policy_status IN ('drift', 'refused')),
				COALESCE(bool_or(inconsistent), false)
			FROM (SELECT *, `+policy+` AS listed FROM classified) c`, args...).Scan(&health.Total, &health.Online, &health.Outdated, &health.Drift, &inconsistent); err != nil {
			return control.FleetHealth{}, err
		}
		if inconsistent {
			return control.FleetHealth{}, control.ErrInconsistentAssignment
		}
		health.Offline = health.Total - health.Online
		return health, nil
	})
}

// AgentStatusGroups counts agents by application, environment and status in
// the database, one row per group, as control.AgentStatus groups them.
func (s *Store) AgentStatusGroups(ctx context.Context) ([]control.AgentStatusGroup, error) {
	var args sqlArgs
	cutoff := args.add(s.now().UTC().Add(-s.offlineTTL()))
	where, args := tenancy.FromContext(ctx).PostgreSQL("g.application_id", []string{"a.deleted_at IS NULL"}, args)
	rows, err := s.one().QueryContext(ctx, `
		SELECT g.application_id, g.environment_id, derived.grouped, count(*), max(g.last_seen_at)
		FROM agents g
		JOIN applications a ON a.id = g.application_id
		CROSS JOIN LATERAL (SELECT CASE WHEN `+connectivitySQL("g.status", "g.last_seen_at", cutoff)+` = 'offline' THEN 'offline'
			ELSE `+normalizedStatusSQL("g.status")+` END AS grouped) derived
		WHERE `+strings.Join(where, " AND ")+`
		GROUP BY g.application_id, g.environment_id, derived.grouped`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := []control.AgentStatusGroup{}
	for rows.Next() {
		var group control.AgentStatusGroup
		if err := rows.Scan(&group.ApplicationID, &group.EnvironmentID, &group.Status, &group.Agents, &group.LastSeenAt); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

func (s *Store) GetAgent(ctx context.Context, agentID string) (control.AgentView, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AgentView, error) {
		return s.agentView(ctx, tx, agentID)
	})
}

func (s *Store) agentView(ctx context.Context, tx *sql.Tx, agentID string) (control.AgentView, error) {
	views, _, err := s.agentViews(ctx, tx, agentFilter{AgentQuery: control.AgentQuery{IncludeIgnored: true}, scope: tenancy.All(), id: agentID}, false)
	if err != nil {
		return control.AgentView{}, err
	}
	if len(views) == 0 {
		return control.AgentView{}, control.ErrNotFound
	}
	return views[0], nil
}

// agentFleet is what agent views are derived from, as tx sees it now.
func (s *Store) agentFleet(ctx context.Context, tx *sql.Tx) (control.AgentFleet, error) {
	settings, err := s.systemSettings(ctx, tx)
	if err != nil {
		return control.AgentFleet{}, err
	}
	return control.AgentFleet{Now: s.now().UTC(), OfflineTTL: s.offlineTTL(), MinimumVersion: settings.AgentMinimumVersion}, nil
}

// agentViews runs the agent views statement in tx. A paged read counts
// every match and fails when any agent the filter selects has an
// inconsistent assignment, then reads only the query's page.
func (s *Store) agentViews(ctx context.Context, tx *sql.Tx, filter agentFilter, paged bool) ([]control.AgentView, int, error) {
	fleet, err := s.agentFleet(ctx, tx)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	if paged {
		var args sqlArgs
		statement, policy := s.agentViewsSQL(filter, fleet, &args)
		var inconsistent bool
		if err := tx.QueryRowContext(ctx, statement+`SELECT count(*) FILTER (WHERE `+policy+`), COALESCE(bool_or(inconsistent), false) FROM classified`, args...).Scan(&total, &inconsistent); err != nil {
			return nil, 0, err
		}
		if inconsistent {
			return nil, 0, control.ErrInconsistentAssignment
		}
	}
	var args sqlArgs
	statement, policy := s.agentViewsSQL(filter, fleet, &args)
	statement += `SELECT ` + agentColumns + ` FROM classified WHERE ` + policy + `
		ORDER BY (connectivity <> 'online'), sort_key COLLATE "C", id COLLATE "C"`
	if paged && filter.Limit > 0 {
		statement += " LIMIT " + args.add(filter.Limit)
	}
	if paged && filter.Offset > 0 {
		statement += " OFFSET " + args.add(filter.Offset)
	}
	rows, err := tx.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var views []control.AgentView
	for rows.Next() {
		view, inconsistent, err := scanAgentView(rows)
		if err != nil {
			return nil, 0, err
		}
		if inconsistent {
			return nil, 0, control.ErrInconsistentAssignment
		}
		views = append(views, view)
	}
	return views, total, rows.Err()
}

func scanAgentView(row interface{ Scan(...any) error }) (control.AgentView, bool, error) {
	var view control.AgentView
	var ignoredAt, assignedAt sql.NullTime
	var state, scopeKind, installedName string
	var effective control.EffectivePolicy
	var inconsistent bool
	err := row.Scan(&view.Revision, &view.ID, &view.ApplicationID, &view.EnvironmentID, &view.Hostname, &view.Alias, &view.Runtime, &view.Version, &view.Status,
		&view.LastSeenAt, &view.RegisteredAt, &ignoredAt, &state, &view.Connectivity, &view.VersionStatus, &view.PolicyStatus, &inconsistent,
		&effective.AssignmentID, &scopeKind, &assignedAt, &effective.PolicyID, &effective.PolicyName, &effective.Version, &effective.Rollout,
		&installedName)
	if err != nil {
		return control.AgentView{}, false, err
	}
	if ignoredAt.Valid {
		view.IgnoredAt = ignoredAt.Time
	}
	view.RuntimeState = control.ParseRuntimeState(state)
	if reported := view.RuntimeState; reported != nil && reported.InstalledPolicyID != "" {
		view.Installed = &control.PolicyRef{PolicyID: reported.InstalledPolicyID, PolicyName: installedName, Version: reported.InstalledPolicyVersion}
	}
	if effective.AssignmentID != "" {
		effective.ScopeKind, effective.AssignedAt = control.ScopeKind(scopeKind), assignedAt.Time
		view.Effective = &effective
	}
	return view, inconsistent, nil
}

// UpdateAgent changes an agent prepared against its current revision, and
// the keys derived from its alias with it.
func (s *Store) UpdateAgent(ctx context.Context, agentID string, patch control.AgentPatch) (control.AgentView, error) {
	patch = patch.Normalized()
	details := map[string]any{}
	if patch.Alias != nil {
		details["alias"] = *patch.Alias
	}
	var ignored sql.NullBool
	if patch.Ignored != nil {
		ignored = sql.NullBool{Bool: *patch.Ignored, Valid: true}
		details["ignored"] = *patch.Ignored
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.AgentView, error) {
		current, err := s.agentView(ctx, tx, agentID)
		if err != nil {
			return control.AgentView{}, err
		}
		if err := liveApplication(ctx, tx, current.ApplicationID); err != nil {
			return control.AgentView{}, err
		}
		if err := revise("agent", current, current.Revision, patch.ExpectedRevision); err != nil {
			return control.AgentView{}, err
		}
		edited := current.Agent
		if patch.Alias != nil {
			edited.Alias = *patch.Alias
		}
		details["name"] = edited.DisplayName()
		if _, err := tx.ExecContext(ctx, `
			UPDATE agents
			SET alias = $2, search_key = $3, sort_key = $4,
				ignored_at = CASE WHEN $5::boolean IS NULL THEN ignored_at WHEN $5::boolean THEN COALESCE(ignored_at, $6) END,
				revision = revision + 1, updated_at = $6
			WHERE id = $1
		`, agentID, edited.Alias, control.AgentSearchKey(edited), control.AgentSortKey(edited), ignored, s.now().UTC()); err != nil {
			return control.AgentView{}, mapConstraintError(err)
		}
		if err := s.audit(ctx, tx, control.AuditAgentUpdate, agentID, details); err != nil {
			return control.AgentView{}, err
		}
		return s.agentView(ctx, tx, agentID)
	})
}

// DeleteAgents deletes the agents of live applications in the caller's scope
// among ids and reports them, in the order asked.
func (s *Store) DeleteAgents(ctx context.Context, agentIDs []string) (control.AgentBatchOperationReport, error) {
	ids := control.NormalizeAgentIDs(agentIDs)
	if len(ids) == 0 {
		return control.AgentBatchOperationReport{}, control.InvalidField("/ids", control.FieldTooShort, "must name at least one agent")
	}
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.AgentBatchOperationReport, error) {
		where, args := tenancy.FromContext(ctx).PostgreSQL("g.application_id", []string{"g.id = ANY($1::text[])", "a.id = g.application_id", "a.deleted_at IS NULL"}, []any{ids})
		rows, err := tx.QueryContext(ctx, `DELETE FROM agents g USING applications a WHERE `+strings.Join(where, " AND ")+` RETURNING g.id`, args...)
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
		if err := closeRows(rows); err != nil {
			return control.AgentBatchOperationReport{}, err
		}
		deleted := slices.DeleteFunc(ids, func(id string) bool { return !gone[id] })
		if len(deleted) > 0 {
			if err := s.audit(ctx, tx, control.AuditAgentDelete, "agents", map[string]any{"ids": deleted, "count": len(deleted)}); err != nil {
				return control.AgentBatchOperationReport{}, err
			}
		}
		return control.AgentBatchOperationReport{IDs: deleted, Count: len(deleted)}, nil
	})
}

// RegisterAgent registers an agent of the application the request
// authenticated as, in an environment of that application.
func (s *Store) RegisterAgent(ctx context.Context, input control.Agent) (control.Agent, error) {
	if err := control.ValidateAgentRegistration(input); err != nil {
		return control.Agent{}, err
	}
	return within(ctx, s, agent, func(ctx context.Context, tx *sql.Tx) (control.Agent, error) {
		credential, _ := control.AgentCredentialFrom(ctx)
		exists, err := rowExists(ctx, tx, `SELECT 1 FROM environments WHERE id = $1 AND application_id = $2`, input.EnvironmentID, credential.ApplicationID)
		if err != nil {
			return control.Agent{}, err
		}
		if !exists {
			return control.Agent{}, control.ErrNotFound
		}
		registered := control.RegisteredAgent(credential.ApplicationID, input, s.now().UTC())
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at, created_at, updated_at,
				search_key, sort_key, version_key)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $8, $9, $10, NULLIF($11, ''))
			RETURNING revision
		`, registered.ID, registered.ApplicationID, registered.EnvironmentID, registered.Hostname, registered.Runtime, registered.Version, registered.Status,
			registered.LastSeenAt, control.AgentSearchKey(registered), control.AgentSortKey(registered), control.VersionKey(registered.Version)).Scan(&registered.Revision); err != nil {
			return control.Agent{}, mapConstraintError(err)
		}
		chain, err := s.chainAssignments(ctx, tx, registered.ApplicationID, registered.EnvironmentID)
		if err != nil {
			return control.Agent{}, err
		}
		if registered.Effective, err = chain.Resolve(registered.ID, registered.ApplicationID, registered.EnvironmentID); err != nil {
			return control.Agent{}, err
		}
		return registered, nil
	})
}

// AuthorizeAgent checks what an agent request authenticates with: the
// application's secret and, when they are named, that the environment is the
// application's and the agent a live agent of it. It returns the credential
// the request's writes confirm again once they hold the installation lock.
func (s *Store) AuthorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) (control.AgentCredential, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AgentCredential, error) {
		credential := control.AgentCredential{ApplicationID: appID}
		var storedSecretHash string
		err := tx.QueryRowContext(ctx, `
			SELECT secret_hash, secret_version FROM applications WHERE id = $1 AND deleted_at IS NULL
		`, appID).Scan(&storedSecretHash, &credential.SecretVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return control.AgentCredential{}, control.ErrUnauthorized
		}
		if err != nil {
			return control.AgentCredential{}, err
		}
		if subtle.ConstantTimeCompare([]byte(storedSecretHash), []byte(hashSecret(appSecret))) != 1 {
			return control.AgentCredential{}, control.ErrUnauthorized
		}
		if environmentID != "" {
			exists, err := rowExists(ctx, tx, `SELECT 1 FROM environments WHERE id = $1 AND application_id = $2`, environmentID, appID)
			if err != nil {
				return control.AgentCredential{}, err
			}
			if !exists {
				return control.AgentCredential{}, control.ErrUnauthorized
			}
		}
		if agentID == "" {
			return credential, nil
		}
		placement, err := agentPlacement(ctx, tx, agentID)
		if err != nil {
			return control.AgentCredential{}, err
		}
		if placement.appID != appID || environmentID != "" && placement.envID != environmentID {
			return control.AgentCredential{}, control.ErrUnauthorized
		}
		return credential, placement.check()
	})
}

// placement is where a live agent is stored.
type placement struct {
	appID, envID string
	// consistent is whether the environment belongs to the application. The
	// foreign keys alone do not say so: the agents table was created with one
	// key to each.
	consistent bool
}

func (p placement) check() error {
	if !p.consistent {
		return control.ErrInconsistentPlacement
	}
	return nil
}

// placedAgent is agentPlacement for the paths that act for the agent, which
// have nothing to do for one whose placement is inconsistent.
func placedAgent(ctx context.Context, q reader, agentID string) (placement, error) {
	p, err := agentPlacement(ctx, q, agentID)
	if err != nil {
		return placement{}, err
	}
	return p, p.check()
}

// agentPlacement reads where an agent is placed, ErrAgentNotFound when it is
// not a live agent. Every path that acts for an agent reads its placement
// here, so a mismatched pair is found the same way by all of them.
func agentPlacement(ctx context.Context, q reader, agentID string) (placement, error) {
	var p placement
	err := q.QueryRowContext(ctx, `
		SELECT g.application_id, g.environment_id, e.id IS NOT NULL
		FROM agents g
		JOIN applications a ON a.id = g.application_id
		LEFT JOIN environments e ON e.id = g.environment_id AND e.application_id = g.application_id
		WHERE g.id = $1 AND a.deleted_at IS NULL`, agentID).Scan(&p.appID, &p.envID, &p.consistent)
	if errors.Is(err, sql.ErrNoRows) {
		return placement{}, control.ErrAgentNotFound
	}
	return p, err
}

// HeartbeatAgent records a heartbeat of a live agent and resolves what it
// runs. A heartbeat is telemetry: it updates the agent's own row and nothing
// else, not even its revision. A broken assignment still leaves the
// heartbeat recorded.
func (s *Store) HeartbeatAgent(ctx context.Context, agentID string, status string, runtimeState ...*control.AgentRuntimeState) (control.Agent, error) {
	status, err := control.CheckReportedStatus(status)
	if err != nil {
		return control.Agent{}, err
	}
	// A report is stored in its one canonical form, the normalized state as
	// Go writes it, and one that reports nothing removes the stored state.
	reported := len(runtimeState) > 0 && runtimeState[0] != nil
	var stateJSON sql.NullString
	if reported {
		if state := runtimeState[0].Normalized(); state != nil {
			encoded, err := json.Marshal(state)
			if err != nil {
				return control.Agent{}, err
			}
			stateJSON = sql.NullString{String: string(encoded), Valid: true}
		}
	}
	var unresolved error
	beat, err := within(ctx, s, agent, func(ctx context.Context, tx *sql.Tx) (control.Agent, error) {
		if _, err := placedAgent(ctx, tx, agentID); err != nil {
			return control.Agent{}, err
		}
		// The latest arrival replaces status and state whole: a report carries
		// nothing the server could order it by but its arrival. The timestamp
		// is held at its stored value, so that a clock that steps back cannot
		// make an agent that just reported look as if it stopped.
		beat, err := scanAgent(tx.QueryRowContext(ctx, `
			UPDATE agents g
			SET status = $2,
				last_seen_at = GREATEST(g.last_seen_at, $3),
				updated_at = GREATEST(g.updated_at, $3),
				labels = CASE WHEN NOT $5::boolean THEN g.labels WHEN $4::jsonb IS NULL THEN g.labels - 'runtime_state'
					ELSE COALESCE(g.labels, '{}'::jsonb) || jsonb_build_object('runtime_state', $4::jsonb) END
			WHERE g.id = $1
			RETURNING g.revision, g.id, g.application_id, g.environment_id, g.hostname, COALESCE(g.alias, ''), g.runtime, g.version, g.status,
				g.last_seen_at, g.created_at, g.ignored_at, COALESCE(g.labels->'runtime_state', 'null'::jsonb)::text
		`, agentID, status, s.now().UTC(), stateJSON, reported))
		if err != nil {
			return control.Agent{}, mapConstraintError(err)
		}
		chain, err := s.chainAssignments(ctx, tx, beat.ApplicationID, beat.EnvironmentID)
		if err != nil {
			return control.Agent{}, err
		}
		beat.Effective, unresolved = chain.Resolve(beat.ID, beat.ApplicationID, beat.EnvironmentID)
		return beat, nil
	})
	if err != nil {
		return control.Agent{}, err
	}
	return beat, unresolved
}

// GetAgentPolicy builds the complete document an agent pulls, policy and
// configuration, in one snapshot, so it is a state the system was in: an
// assignment or settings change committed meanwhile shows in the next pull,
// and a deletion meanwhile is no 404 the daemon would read as withdrawal.
func (s *Store) GetAgentPolicy(ctx context.Context, agentID string) (control.AgentPolicy, error) {
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.AgentPolicy, error) {
		placement, err := placedAgent(ctx, tx, agentID)
		if err != nil {
			return control.AgentPolicy{}, err
		}
		appID, envID := placement.appID, placement.envID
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
		if document.Config, err = s.applicationConfig(ctx, tx, appID, envID); err != nil {
			return control.AgentPolicy{}, err
		}
		return document, nil
	})
}

// keyAgents writes the keys Go derives for agents stored before agents had
// them, a batch at a time. It holds the installation lock exclusively, so no
// agent changes while it reads and writes.
func (s *Store) keyAgents(ctx context.Context) error {
	return s.transact(ctx, keyAgentsJob, func(ctx context.Context, tx *sql.Tx) error {
		for {
			rows, err := tx.QueryContext(ctx, `
				SELECT id, hostname, COALESCE(alias, ''), version
				FROM agents
				WHERE search_key IS NULL
				ORDER BY id LIMIT 500`)
			if err != nil {
				return err
			}
			var ids, searchKeys, sortKeys, versionKeys []string
			for rows.Next() {
				var agent control.Agent
				if err := rows.Scan(&agent.ID, &agent.Hostname, &agent.Alias, &agent.Version); err != nil {
					rows.Close()
					return err
				}
				ids = append(ids, agent.ID)
				searchKeys, sortKeys, versionKeys = append(searchKeys, control.AgentSearchKey(agent)), append(sortKeys, control.AgentSortKey(agent)), append(versionKeys, control.VersionKey(agent.Version))
			}
			rows.Close()
			if err := rows.Err(); err != nil || len(ids) == 0 {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE agents g
				SET search_key = k.search_key, sort_key = k.sort_key, version_key = NULLIF(k.version_key, '')
				FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS k(id, search_key, sort_key, version_key)
				WHERE g.id = k.id
			`, ids, searchKeys, sortKeys, versionKeys); err != nil {
				return err
			}
		}
	})
}

func scanAgent(row interface {
	Scan(...any) error
}) (control.Agent, error) {
	var agent control.Agent
	var ignoredAt sql.NullTime
	var runtimeStateJSON sql.NullString
	err := row.Scan(
		&agent.Revision,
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
		agent.RuntimeState = control.ParseRuntimeState(runtimeStateJSON.String)
	}
	return agent, err
}
