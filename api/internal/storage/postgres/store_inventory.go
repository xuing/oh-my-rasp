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
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// dependencyListOrder is the list order, which control.compareDependencies
// mirrors: worst severity, highest CVSS, then name. The rest breaks ties so
// paging never repeats or skips a row.
const dependencyListOrder = `
	ORDER BY d.severity_rank DESC, d.max_cvss DESC, d.name COLLATE "C", d.version COLLATE "C",
		d.ecosystem COLLATE "C", COALESCE(d.environment_id, '') COLLATE "C", d.id COLLATE "C"`

const dependencyColumns = `d.id, d.application_id, COALESCE(d.environment_id, ''), COALESCE(d.agent_id, ''), d.name, d.version,
	d.ecosystem, d.package_path, d.licenses::text, d.vulnerabilities::text, d.last_observed_at`

func (s *Store) IngestDependency(ctx context.Context, dep control.Dependency) (control.Dependency, error) {
	dep = control.NormalizeDependency(dep)
	if err := control.ValidateDependency(dep); err != nil {
		return control.Dependency{}, err
	}
	dep.ObservedAt = control.ObservationTime(dep.ObservedAt, s.now)
	licenses := dep.Licenses
	if licenses == nil {
		licenses = []string{}
	}
	vulnerabilities := dep.Vulnerabilities
	if vulnerabilities == nil {
		vulnerabilities = []control.DependencyVulnerability{}
	}
	licensesJSON, err := json.Marshal(licenses)
	if err != nil {
		return control.Dependency{}, err
	}
	vulnerabilitiesJSON, err := json.Marshal(vulnerabilities)
	if err != nil {
		return control.Dependency{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Dependency{}, err
	}
	defer rollback(tx)
	// Reports of one package are serialized, so two environments (or two
	// agents of one) cannot both insert or both claim the same legacy row.
	lockKey := strings.Join([]string{dep.ApplicationID, dep.Name, dep.Version, dep.Ecosystem}, "\x1f")
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return control.Dependency{}, err
	}
	var agentID any
	dep.EnvironmentID = ""
	if dep.AgentID != "" {
		// The agent row is held against deletion until this report commits, so
		// an agent deleted after the request was authorized is refused here
		// and never left behind as a reference.
		err := tx.QueryRowContext(ctx, `SELECT environment_id FROM agents WHERE id = $1 AND application_id = $2 FOR KEY SHARE`, dep.AgentID, dep.ApplicationID).Scan(&dep.EnvironmentID)
		if errors.Is(err, sql.ErrNoRows) {
			return control.Dependency{}, control.ErrAgentNotFound
		}
		if err != nil {
			return control.Dependency{}, err
		}
		agentID = dep.AgentID
	}
	// A package is one row per application and environment, plus possibly one
	// recorded before environments were tracked, which has none. A report
	// updates its own environment's row; a report newer than the unattributed
	// row takes it over instead of creating a row.
	environment := nullIfEmpty(dep.EnvironmentID)
	found := false
	for _, current := range []string{dep.EnvironmentID, ""} {
		var observed time.Time
		err := tx.QueryRowContext(ctx, `
			SELECT id, last_observed_at FROM application_dependencies
			WHERE application_id = $1 AND name = $2 AND version = $3 AND ecosystem = $4 AND COALESCE(environment_id, '') = $5
			FOR UPDATE`, dep.ApplicationID, dep.Name, dep.Version, dep.Ecosystem, current).Scan(&dep.ID, &observed)
		if errors.Is(err, sql.ErrNoRows) {
			if dep.EnvironmentID == "" {
				break
			}
			continue
		}
		if err != nil {
			return control.Dependency{}, err
		}
		if current != dep.EnvironmentID && !control.AdoptsUnattributedDependency(dep.ObservedAt, observed) {
			break
		}
		// A report overtaken by a newer observation changes nothing; at the
		// same instant the later arrival wins.
		if observed.After(dep.ObservedAt) {
			return scanDependency(tx.QueryRowContext(ctx, `SELECT `+dependencyColumns+` FROM application_dependencies d WHERE d.id = $1`, dep.ID))
		}
		found = true
		break
	}
	if found {
		if _, err := tx.ExecContext(ctx, `
			UPDATE application_dependencies SET
				environment_id = $2,
				agent_id = COALESCE($3, agent_id),
				package_path = $4,
				licenses = $5::jsonb,
				vulnerabilities = $6::jsonb,
				severity_rank = $7,
				max_cvss = $8,
				known_exploited = $9,
				last_observed_at = $10
			WHERE id = $1`, dep.ID, environment, agentID, dep.PackagePath, string(licensesJSON), string(vulnerabilitiesJSON), dep.SeverityRank(), dep.MaxCVSS(), dep.KnownExploited, dep.ObservedAt); err != nil {
			return control.Dependency{}, mapConstraintError(err)
		}
	} else {
		dep.ID = control.NewID("dep")
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO application_dependencies (
				id, application_id, environment_id, agent_id, name, version, ecosystem, package_path,
				licenses, vulnerabilities, severity_rank, max_cvss, known_exploited, first_observed_at, last_observed_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11, $12, $13, $14, $14)
		`, dep.ID, dep.ApplicationID, environment, agentID, dep.Name, dep.Version, dep.Ecosystem, dep.PackagePath, string(licensesJSON), string(vulnerabilitiesJSON), dep.SeverityRank(), dep.MaxCVSS(), dep.KnownExploited, dep.ObservedAt); err != nil {
			return control.Dependency{}, mapConstraintError(err)
		}
	}
	if err := s.audit(ctx, tx, auditActorForAgent(dep.AgentID), "dependency.ingest", dep.ID, map[string]any{
		"application_id":  dep.ApplicationID,
		"environment_id":  dep.EnvironmentID,
		"ecosystem":       dep.Ecosystem,
		"package_path":    dep.PackagePath,
		"name":            dep.Name,
		"version":         dep.Version,
		"vulnerabilities": len(dep.Vulnerabilities),
	}); err != nil {
		return control.Dependency{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.Dependency{}, err
	}
	if s.analytics != nil {
		_ = s.analytics.IngestDependency(ctx, dep, dep.EnvironmentID)
	}
	return dep, nil
}

func (s *Store) IngestBaselineFinding(ctx context.Context, finding control.BaselineFinding) (control.BaselineFinding, error) {
	finding = control.NormalizeBaselineFinding(finding)
	if err := control.ValidateBaselineFinding(finding); err != nil {
		return control.BaselineFinding{}, err
	}
	finding.ObservedAt = control.ObservationTime(finding.ObservedAt, s.now)
	finding.ID = control.NewID("bsl")
	attributes, err := json.Marshal(emptyMap(finding.Attributes))
	if err != nil {
		return control.BaselineFinding{}, fmt.Errorf("%w: baseline finding attributes must be JSON", control.ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.BaselineFinding{}, err
	}
	defer rollback(tx)
	// The agent row is held against deletion until this report commits, so an
	// agent deleted after the request was authorized is refused here.
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM agents WHERE id = $1 FOR KEY SHARE`, finding.AgentID).Scan(&held); errors.Is(err, sql.ErrNoRows) {
		return control.BaselineFinding{}, control.ErrAgentNotFound
	} else if err != nil {
		return control.BaselineFinding{}, err
	}
	// Re-reporting a finding updates its row and keeps its id, unless a newer
	// observation is already stored; at the same instant the later arrival
	// wins. The stored row is what the caller gets back.
	written, err := tx.ExecContext(ctx, `
		INSERT INTO baseline_findings (
			id, application_id, environment_id, agent_id, check_id, title, category,
			severity, status, resource, remediation, attributes, observed_at, ingested_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14)
		ON CONFLICT (application_id, environment_id, agent_id, check_id, resource)
		DO UPDATE SET
			title = EXCLUDED.title,
			category = EXCLUDED.category,
			severity = EXCLUDED.severity,
			status = EXCLUDED.status,
			remediation = EXCLUDED.remediation,
			attributes = EXCLUDED.attributes,
			observed_at = EXCLUDED.observed_at,
			ingested_at = EXCLUDED.ingested_at
		WHERE baseline_findings.observed_at <= EXCLUDED.observed_at
	`, finding.ID, finding.ApplicationID, finding.EnvironmentID, finding.AgentID, finding.CheckID, finding.Title, finding.Category, finding.Severity, finding.Status, finding.Resource, finding.Remediation, string(attributes), finding.ObservedAt, s.now().UTC())
	if err != nil {
		return control.BaselineFinding{}, mapConstraintError(err)
	}
	stored, err := scanBaselineFinding(tx.QueryRowContext(ctx, `SELECT `+baselineColumns+` FROM `+baselineFrom+`
		WHERE f.application_id = $1 AND f.environment_id = $2 AND f.agent_id = $3 AND f.check_id = $4 AND f.resource = $5`,
		finding.ApplicationID, finding.EnvironmentID, finding.AgentID, finding.CheckID, finding.Resource))
	if err != nil {
		return control.BaselineFinding{}, err
	}
	finding = stored
	if changed, err := written.RowsAffected(); err != nil {
		return control.BaselineFinding{}, err
	} else if changed == 0 {
		// Overtaken by a newer observation: nothing was written, so nothing is
		// audited.
		return finding, nil
	}
	if err := s.audit(ctx, tx, auditActorForAgent(finding.AgentID), "baseline.ingest", finding.ID, map[string]any{
		"application_id": finding.ApplicationID,
		"environment_id": finding.EnvironmentID,
		"agent_id":       finding.AgentID,
		"check_id":       finding.CheckID,
		"severity":       finding.Severity,
		"status":         finding.Status,
		"resource":       finding.Resource,
	}); err != nil {
		return control.BaselineFinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.BaselineFinding{}, err
	}
	return finding, nil
}

// dependencyWhere is the filter set list, summary and export share: the live
// applications of the store's organization the caller may see (the context's
// scope), then the query's filters.
func (s *Store) dependencyWhere(ctx context.Context, query control.DependencyQuery) (string, []any) {
	clauses, args := tenancy.FromContext(ctx).PostgreSQL("d.application_id", []string{liveApplicationOf("d", 1)}, []any{s.organizationID})
	add := func(clause string, value any) {
		args = append(args, value)
		clauses = append(clauses, fmt.Sprintf(clause, len(args)))
	}
	if query.ApplicationID != "" {
		add("d.application_id = $%d", query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		add("d.environment_id = $%d", query.EnvironmentID)
	}
	if query.Q != "" {
		add("strpos(lower(d.name), lower($%d)) > 0", query.Q)
	}
	if query.Ecosystem != "" {
		add("d.ecosystem = $%d", query.Ecosystem)
	}
	if query.MinSeverity != "" {
		add("d.severity_rank >= $%d", control.SeverityRank(query.MinSeverity))
	}
	if query.Vulnerable != nil {
		clauses = append(clauses, map[bool]string{true: "d.severity_rank > 0", false: "d.severity_rank = 0"}[*query.Vulnerable])
	}
	if query.KnownExploited != nil {
		clauses = append(clauses, map[bool]string{true: "d.known_exploited", false: "NOT d.known_exploited"}[*query.KnownExploited])
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// snapshot runs reads against one consistent view of the database.
func (s *Store) snapshot(ctx context.Context, read func(q queryer) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer rollback(tx)
	return read(tx)
}

func (s *Store) ListDependencies(ctx context.Context, query control.DependencyQuery) (control.DependencyPage, error) {
	query, err := control.NormalizeDependencyQuery(query)
	if err != nil {
		return control.DependencyPage{}, err
	}
	where, args := s.dependencyWhere(ctx, query)
	page := control.DependencyPage{Items: []control.Dependency{}}
	err = s.snapshot(ctx, func(q queryer) error {
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM application_dependencies d`+where, args...).Scan(&page.Total); err != nil {
			return err
		}
		listArgs := append(args[:len(args):len(args)], query.Limit, query.Offset)
		rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT %s FROM application_dependencies d%s%s LIMIT $%d OFFSET $%d`,
			dependencyColumns, where, dependencyListOrder, len(args)+1, len(args)+2), listArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			dep, err := scanDependency(rows)
			if err != nil {
				return err
			}
			page.Items = append(page.Items, dep)
		}
		return rows.Err()
	})
	return page, err
}

func (s *Store) StreamDependencies(ctx context.Context, query control.DependencyQuery, visit func(control.Dependency) error) error {
	query, err := control.NormalizeDependencyQuery(query)
	if err != nil {
		return err
	}
	where, args := s.dependencyWhere(ctx, query)
	rows, err := s.db.QueryContext(ctx, `SELECT `+dependencyColumns+` FROM application_dependencies d`+where+dependencyListOrder, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		dep, err := scanDependency(rows)
		if err != nil {
			return err
		}
		if err := visit(dep); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) DependencySummary(ctx context.Context, query control.DependencyQuery) (control.DependencySummary, error) {
	query, err := control.NormalizeDependencyQuery(query)
	if err != nil {
		return control.DependencySummary{}, err
	}
	where, args := s.dependencyWhere(ctx, query)
	summary := control.DependencySummary{BySeverity: control.NewSeverityCounts()}
	err = s.snapshot(ctx, func(q queryer) error {
		var critical, high, medium, low, unknown int
		if err := q.QueryRowContext(ctx, `
			SELECT COUNT(*),
				COUNT(*) FILTER (WHERE d.severity_rank > 0),
				COUNT(*) FILTER (WHERE d.known_exploited),
				COUNT(*) FILTER (WHERE d.severity_rank = 5),
				COUNT(*) FILTER (WHERE d.severity_rank = 4),
				COUNT(*) FILTER (WHERE d.severity_rank = 3),
				COUNT(*) FILTER (WHERE d.severity_rank = 2),
				COUNT(*) FILTER (WHERE d.severity_rank = 1)
			FROM application_dependencies d`+where, args...).Scan(&summary.DependencyCount, &summary.VulnerableCount, &summary.KnownExploitedCount, &critical, &high, &medium, &low, &unknown); err != nil {
			return err
		}
		summary.BySeverity["critical"], summary.BySeverity["high"], summary.BySeverity["medium"], summary.BySeverity["low"], summary.BySeverity["unknown"] = critical, high, medium, low, unknown
		ecosystems := map[string]int{}
		if err := scanCounts(ctx, q, `
			SELECT d.ecosystem, COUNT(*) FROM application_dependencies d`+whereClauseWith(where, "d.ecosystem <> ''")+` GROUP BY d.ecosystem`, ecosystems, args...); err != nil {
			return err
		}
		summary.ByEcosystem = control.SortedEcosystemCounts(ecosystems)
		return nil
	})
	return summary, err
}

func (s *Store) ListBaselineFindings(ctx context.Context, query control.BaselineFindingQuery) (control.BaselineFindingPage, error) {
	query, err := control.NormalizeBaselineFindingQuery(query)
	if err != nil {
		return control.BaselineFindingPage{}, err
	}
	clauses, args := tenancy.FromContext(ctx).PostgreSQL("f.application_id", []string{liveApplicationOf("f", 1)}, []any{s.organizationID})
	add := func(clause string, value any) {
		args = append(args, value)
		clauses = append(clauses, fmt.Sprintf(clause, len(args)))
	}
	if query.ApplicationID != "" {
		add("f.application_id = $%d", query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		add("f.environment_id = $%d", query.EnvironmentID)
	}
	if query.Severity != "" {
		add("f.severity = $%d", query.Severity)
	}
	if query.Status != "" {
		add("f.status = $%d", query.Status)
	}
	if query.Q != "" {
		add("(strpos(lower(f.title), lower($%[1]d)) > 0 OR strpos(lower(f.check_id), lower($%[1]d)) > 0 OR strpos(lower(f.resource), lower($%[1]d)) > 0)", query.Q)
	}
	where := " WHERE " + strings.Join(clauses, " AND ")
	page := control.BaselineFindingPage{Items: []control.BaselineFinding{}}
	err = s.snapshot(ctx, func(q queryer) error {
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM baseline_findings f`+where, args...).Scan(&page.Total); err != nil {
			return err
		}
		listArgs := append(args[:len(args):len(args)], query.Limit, query.Offset)
		rows, err := q.QueryContext(ctx, fmt.Sprintf(`
			SELECT `+baselineColumns+`
			FROM `+baselineFrom+`%s
			ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
				CASE f.status WHEN 'failed' THEN 0 WHEN 'warning' THEN 1 WHEN 'passed' THEN 2 ELSE 3 END,
				f.check_id COLLATE "C", f.resource COLLATE "C", f.agent_id COLLATE "C"
			LIMIT $%d OFFSET $%d`, where, len(args)+1, len(args)+2), listArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			finding, err := scanBaselineFinding(rows)
			if err != nil {
				return err
			}
			page.Items = append(page.Items, finding)
		}
		return rows.Err()
	})
	return page, err
}

// baselineColumns and baselineFrom read findings with the name of the agent
// that reported them. The join checks the agent belongs to the finding's
// application and environment, so a mismatched row never borrows another
// scope's agent name.
const baselineColumns = `f.id, f.application_id, f.environment_id, f.agent_id, COALESCE(a.hostname, ''), COALESCE(a.alias, ''),
	f.check_id, f.title, f.category, f.severity, f.status, f.resource, f.remediation, f.attributes::text, f.observed_at`

const baselineFrom = `baseline_findings f
	LEFT JOIN agents a ON a.id = f.agent_id AND a.application_id = f.application_id AND a.environment_id = f.environment_id`

type rowScanner interface{ Scan(dest ...any) error }

func scanDependency(rows rowScanner) (control.Dependency, error) {
	var dep control.Dependency
	var licensesJSON, vulnerabilitiesJSON string
	if err := rows.Scan(&dep.ID, &dep.ApplicationID, &dep.EnvironmentID, &dep.AgentID, &dep.Name, &dep.Version, &dep.Ecosystem,
		&dep.PackagePath, &licensesJSON, &vulnerabilitiesJSON, &dep.ObservedAt); err != nil {
		return control.Dependency{}, err
	}
	if err := json.Unmarshal([]byte(licensesJSON), &dep.Licenses); err != nil {
		return control.Dependency{}, err
	}
	if err := json.Unmarshal([]byte(vulnerabilitiesJSON), &dep.Vulnerabilities); err != nil {
		return control.Dependency{}, err
	}
	dep.Assess()
	return dep, nil
}

func scanBaselineFinding(rows rowScanner) (control.BaselineFinding, error) {
	var finding control.BaselineFinding
	var attributes string
	if err := rows.Scan(&finding.ID, &finding.ApplicationID, &finding.EnvironmentID, &finding.AgentID, &finding.AgentHostname, &finding.AgentAlias,
		&finding.CheckID, &finding.Title, &finding.Category, &finding.Severity, &finding.Status, &finding.Resource, &finding.Remediation,
		&attributes, &finding.ObservedAt); err != nil {
		return control.BaselineFinding{}, err
	}
	if err := json.Unmarshal([]byte(attributes), &finding.Attributes); err != nil {
		return control.BaselineFinding{}, err
	}
	return finding, nil
}
