package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) Overview(ctx context.Context, queries ...control.OverviewQuery) (control.Overview, error) {
	query := control.NormalizeOverviewQuery(first(queries))
	overview := control.Overview{
		EventsByType:       map[string]int{},
		EventsBySeverity:   map[string]int{},
		AttackTrend:        []control.TrendPoint{},
		AttacksByHook:      map[string]int{},
		AttacksByAlgorithm: map[string]int{},
		AttacksByUserAgent: map[string]int{},
	}
	appFilters, applicationArgs := query.Scope.PostgreSQL("id", []string{"organization_id = $1", "deleted_at IS NULL"}, []any{s.organizationID})
	applicationWhere := "WHERE " + strings.Join(appFilters, " AND ")
	if query.ApplicationID != "" {
		applicationArgs = append(applicationArgs, query.ApplicationID)
		applicationWhere += fmt.Sprintf(" AND id = $%d", len(applicationArgs))
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM applications `+applicationWhere, applicationArgs...).Scan(&overview.ApplicationCount); err != nil {
		return control.Overview{}, err
	}
	// The agents counted are the organization's agents of live applications, the
	// ones ListAgents and AgentStatusGroups read, in one statement so that
	// a heartbeat or a deletion meanwhile cannot split the total from the online count.
	agentFilters, agentArgs := overviewScope(query, "g.", []string{"a.organization_id = $1", "a.deleted_at IS NULL"}, []any{s.organizationID})
	agentArgs = append(agentArgs, s.now().UTC().Add(-s.offlineTTL()))
	online := connectivitySQL("g.status", "g.last_seen_at", fmt.Sprintf("$%d", len(agentArgs))) + " = 'online'"
	if err := s.db.QueryRowContext(ctx, `
		SELECT count(*), count(*) FILTER (WHERE `+online+`)
		FROM agents g JOIN applications a ON a.id = g.application_id
		WHERE `+strings.Join(agentFilters, " AND "), agentArgs...).Scan(&overview.AgentCount, &overview.OnlineAgents); err != nil {
		return control.Overview{}, err
	}
	scopeWhere, scopeArgs := overviewScopeWhere(query)
	activeEventWhere := whereClauseWith(scopeWhere, "deleted_at IS NULL")
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_ingest_outbox`+activeEventWhere, scopeArgs...).Scan(&overview.EventCount); err != nil {
		return control.Overview{}, err
	}
	if err := scanCounts(ctx, s.db, `SELECT type, COUNT(*) FROM event_ingest_outbox`+activeEventWhere+` GROUP BY type`, overview.EventsByType, scopeArgs...); err != nil {
		return control.Overview{}, err
	}
	if err := scanCounts(ctx, s.db, `SELECT severity, COUNT(*) FROM event_ingest_outbox`+activeEventWhere+` GROUP BY severity`, overview.EventsBySeverity, scopeArgs...); err != nil {
		return control.Overview{}, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_ingest_outbox`+whereClauseWith(activeEventWhere, "type = 'crash'"), scopeArgs...).Scan(&overview.CrashCount); err != nil {
		return control.Overview{}, err
	}
	attackTrend, err := scanTrendPoints(ctx, s.db, `
		SELECT date_trunc('day', occurred_at) AS bucket_start, COUNT(*)
		FROM event_ingest_outbox
	`+whereClauseWith(activeEventWhere, "type = 'attack'")+`
		GROUP BY bucket_start
		ORDER BY bucket_start ASC
	`, scopeArgs...)
	if err != nil {
		return control.Overview{}, err
	}
	overview.AttackTrend = attackTrend
	if err := scanCounts(ctx, s.db, `
		SELECT hook, COUNT(*)
		FROM event_ingest_outbox
	`+whereClauseWith(activeEventWhere, "type = 'attack' AND hook <> ''")+`
		GROUP BY hook
		ORDER BY COUNT(*) DESC, hook ASC
		LIMIT 10
	`, overview.AttacksByHook, scopeArgs...); err != nil {
		return control.Overview{}, err
	}
	if err := scanCounts(ctx, s.db, `
		SELECT algorithm, COUNT(*)
		FROM event_ingest_outbox
	`+whereClauseWith(activeEventWhere, "type = 'attack' AND algorithm <> ''")+`
		GROUP BY algorithm
		ORDER BY COUNT(*) DESC, algorithm ASC
		LIMIT 10
	`, overview.AttacksByAlgorithm, scopeArgs...); err != nil {
		return control.Overview{}, err
	}
	if err := scanCounts(ctx, s.db, `
		SELECT user_agent, COUNT(*)
		FROM (
			SELECT COALESCE(
				NULLIF(attributes->>'user_agent', ''),
				NULLIF(attributes->>'userAgent', ''),
				NULLIF(attributes->>'User-Agent', ''),
				NULLIF(attributes->>'user-agent', ''),
				NULLIF(attributes#>>'{request,user_agent}', ''),
				NULLIF(attributes#>>'{request,userAgent}', ''),
				NULLIF(attributes#>>'{request,headers,User-Agent}', ''),
				NULLIF(attributes#>>'{request,headers,user-agent}', ''),
				NULLIF(attributes#>>'{headers,User-Agent}', ''),
				NULLIF(attributes#>>'{headers,user-agent}', ''),
				'unknown'
			) AS user_agent
			FROM event_ingest_outbox
	`+whereClauseWith(activeEventWhere, "type = 'attack'")+`
		) AS user_agents
		GROUP BY user_agent
		ORDER BY COUNT(*) DESC, user_agent ASC
		LIMIT 10
	`, overview.AttacksByUserAgent, scopeArgs...); err != nil {
		return control.Overview{}, err
	}
	if s.analytics != nil && query.Scope == nil && query.ApplicationID == "" && query.EnvironmentID == "" {
		var deletedCount int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_ingest_outbox WHERE deleted_at IS NOT NULL`).Scan(&deletedCount); err != nil {
			return control.Overview{}, err
		}
		if deletedCount == 0 {
			eventOverview, err := s.analytics.EventOverview(ctx)
			if err == nil {
				overview.EventCount = eventOverview.EventCount
				overview.EventsByType = eventOverview.EventsByType
				overview.EventsBySeverity = eventOverview.EventsBySeverity
			}
		}
	}
	return overview, nil
}

func (s *Store) Observability(ctx context.Context, query control.ObservabilityQuery) (control.ObservabilityReport, error) {
	if s.analytics != nil {
		report, err := s.analytics.Observability(ctx, query)
		if err == nil {
			return report, nil
		}
	}
	return control.ObservabilityReport{
		RuleOverhead:      []control.RuleOverhead{},
		HookLatency:       []control.HookLatency{},
		AgentOverhead:     []control.AgentOverhead{},
		PolicyPerformance: []control.PolicyPerformance{},
	}, nil
}

// RecordRuleOverhead writes per-rule timing rollups directly to ClickHouse
// analytics, bypassing Postgres event_ingest_outbox and audit_logs. When
// ClickHouse analytics is disabled, it is a clean no-op.
func (s *Store) RecordRuleOverhead(ctx context.Context, samples []control.RuleOverheadSample) error {
	if len(samples) == 0 || s.analytics == nil {
		return nil
	}
	recorder, ok := s.analytics.(RuleOverheadAnalytics)
	if !ok {
		return nil
	}
	return recorder.RecordRuleOverheads(ctx, samples)
}

func overviewScopeWhere(query control.OverviewQuery) (string, []any) {
	clauses, args := overviewScope(query, "", nil, nil)
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// overviewScope appends to clauses and args the conditions the query puts on
// rows whose application and environment columns carry prefix.
func overviewScope(query control.OverviewQuery, prefix string, clauses []string, args []any) ([]string, []any) {
	clauses, args = query.Scope.PostgreSQL(prefix+"application_id", clauses, args)
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		clauses = append(clauses, fmt.Sprintf("%sapplication_id = $%d", prefix, len(args)))
	}
	if query.EnvironmentID != "" {
		args = append(args, query.EnvironmentID)
		clauses = append(clauses, fmt.Sprintf("%senvironment_id = $%d", prefix, len(args)))
	}
	return clauses, args
}

func scanTrendPoints(ctx context.Context, q queryer, query string, args ...any) ([]control.TrendPoint, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	points := []control.TrendPoint{}
	for rows.Next() {
		var point control.TrendPoint
		if err := rows.Scan(&point.BucketStart, &point.Count); err != nil {
			return nil, err
		}
		point.BucketStart = point.BucketStart.UTC()
		points = append(points, point)
	}
	return points, rows.Err()
}
