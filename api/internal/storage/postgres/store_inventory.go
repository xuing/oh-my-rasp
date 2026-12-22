package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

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

// IngestDependency stores an agent's report of a package. A package is one
// row per application and environment, plus possibly one recorded before
// environments were tracked, which has none. A report updates its own
// environment's row, unless a newer observation is already stored (at the
// same instant the later arrival wins); a report newer than the unattributed
// row, from an environment that has no row yet, takes that row over instead.
// It is one statement, so reports of one package from several agents at once
// end as one of the orders they could have arrived in.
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
	dep, err = within(ctx, s, agent, func(ctx context.Context, tx *sql.Tx) (control.Dependency, error) {
		var agentID any
		dep.EnvironmentID = ""
		if dep.AgentID != "" {
			err := tx.QueryRowContext(ctx, `SELECT environment_id FROM agents WHERE id = $1 AND application_id = $2`, dep.AgentID, dep.ApplicationID).Scan(&dep.EnvironmentID)
			if errors.Is(err, sql.ErrNoRows) {
				return control.Dependency{}, control.ErrAgentNotFound
			}
			if err != nil {
				return control.Dependency{}, err
			}
			agentID = dep.AgentID
		}
		err := tx.QueryRowContext(ctx, `
			WITH adopted AS (
				DELETE FROM application_dependencies u
				WHERE $3::text IS NOT NULL AND u.application_id = $2 AND u.environment_id IS NULL
					AND u.name = $5 AND u.version = $6 AND u.ecosystem = $7 AND u.last_observed_at < $14
					AND NOT EXISTS (SELECT 1 FROM application_dependencies o WHERE o.application_id = $2 AND o.environment_id = $3
						AND o.name = $5 AND o.version = $6 AND o.ecosystem = $7)
				RETURNING u.id, u.first_observed_at
			)
			INSERT INTO application_dependencies (
				id, application_id, environment_id, agent_id, name, version, ecosystem, package_path,
				licenses, vulnerabilities, severity_rank, max_cvss, known_exploited, first_observed_at, last_observed_at
			)
			SELECT COALESCE((SELECT id FROM adopted), $1), $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11, $12, $13,
				COALESCE((SELECT first_observed_at FROM adopted), $14), $14
			ON CONFLICT (application_id, (COALESCE(environment_id, '')), name, version, ecosystem) DO UPDATE SET
				agent_id = COALESCE(EXCLUDED.agent_id, application_dependencies.agent_id),
				package_path = EXCLUDED.package_path,
				licenses = EXCLUDED.licenses,
				vulnerabilities = EXCLUDED.vulnerabilities,
				severity_rank = EXCLUDED.severity_rank,
				max_cvss = EXCLUDED.max_cvss,
				known_exploited = EXCLUDED.known_exploited,
				last_observed_at = EXCLUDED.last_observed_at
			WHERE application_dependencies.last_observed_at <= EXCLUDED.last_observed_at
			RETURNING id
		`, control.NewID("dep"), dep.ApplicationID, nullIfEmpty(dep.EnvironmentID), agentID, dep.Name, dep.Version, dep.Ecosystem, dep.PackagePath,
			string(licensesJSON), string(vulnerabilitiesJSON), dep.SeverityRank(), dep.MaxCVSS(), dep.KnownExploited, dep.ObservedAt).Scan(&dep.ID)
		if err == nil {
			return dep, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return control.Dependency{}, mapConstraintError(err)
		}
		// A newer observation is stored: the report changes nothing.
		return scanDependency(tx.QueryRowContext(ctx, `SELECT `+dependencyColumns+` FROM application_dependencies d
			WHERE d.application_id = $1 AND COALESCE(d.environment_id, '') = $2 AND d.name = $3 AND d.version = $4 AND d.ecosystem = $5`,
			dep.ApplicationID, dep.EnvironmentID, dep.Name, dep.Version, dep.Ecosystem))
	})
	if err != nil {
		return control.Dependency{}, err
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
	return within(ctx, s, agent, func(ctx context.Context, tx *sql.Tx) (control.BaselineFinding, error) {
		known, err := rowExists(ctx, tx, `SELECT 1 FROM agents WHERE id = $1`, finding.AgentID)
		if err != nil {
			return control.BaselineFinding{}, err
		}
		if !known {
			return control.BaselineFinding{}, control.ErrAgentNotFound
		}
		// Re-reporting a finding updates its row and keeps its id, unless a newer
		// observation is already stored; at the same instant the later arrival
		// wins. The stored row is what the caller gets back.
		if _, err := tx.ExecContext(ctx, `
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
		`, finding.ID, finding.ApplicationID, finding.EnvironmentID, finding.AgentID, finding.CheckID, finding.Title, finding.Category, finding.Severity, finding.Status, finding.Resource, finding.Remediation, string(attributes), finding.ObservedAt, s.now().UTC()); err != nil {
			return control.BaselineFinding{}, mapConstraintError(err)
		}
		return scanBaselineFinding(tx.QueryRowContext(ctx, `SELECT `+baselineColumns+` FROM `+baselineFrom+`
			WHERE f.application_id = $1 AND f.environment_id = $2 AND f.agent_id = $3 AND f.check_id = $4 AND f.resource = $5`,
			finding.ApplicationID, finding.EnvironmentID, finding.AgentID, finding.CheckID, finding.Resource))
	})
}

// liveApplicationOf restricts a query on a table that carries application_id
// to applications that are not deleted.
func liveApplicationOf(table string) string {
	return "EXISTS (SELECT 1 FROM applications live WHERE live.id = " + table + ".application_id AND live.deleted_at IS NULL)"
}

// dependencyWhere is the filter set list, summary and export share: the live
// applications the caller may see (the context's scope), then the query's
// filters.
func dependencyWhere(ctx context.Context, query control.DependencyQuery) (string, []any) {
	clauses, args := tenancy.FromContext(ctx).PostgreSQL("d.application_id", []string{liveApplicationOf("d")}, nil)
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

func (s *Store) ListDependencies(ctx context.Context, query control.DependencyQuery) (control.DependencyPage, error) {
	query, err := control.NormalizeDependencyQuery(query)
	if err != nil {
		return control.DependencyPage{}, err
	}
	where, args := dependencyWhere(ctx, query)
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.DependencyPage, error) {
		page := control.DependencyPage{Items: []control.Dependency{}}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM application_dependencies d`+where, args...).Scan(&page.Total); err != nil {
			return control.DependencyPage{}, err
		}
		listArgs := append(args[:len(args):len(args)], query.Limit, query.Offset)
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT %s FROM application_dependencies d%s%s LIMIT $%d OFFSET $%d`,
			dependencyColumns, where, dependencyListOrder, len(args)+1, len(args)+2), listArgs...)
		if err != nil {
			return control.DependencyPage{}, err
		}
		defer rows.Close()
		for rows.Next() {
			dep, err := scanDependency(rows)
			if err != nil {
				return control.DependencyPage{}, err
			}
			page.Items = append(page.Items, dep)
		}
		return page, rows.Err()
	})
}

func (s *Store) StreamDependencies(ctx context.Context, query control.DependencyQuery, visit func(control.Dependency) error) error {
	query, err := control.NormalizeDependencyQuery(query)
	if err != nil {
		return err
	}
	where, args := dependencyWhere(ctx, query)
	rows, err := s.one().QueryContext(ctx, `SELECT `+dependencyColumns+` FROM application_dependencies d`+where+dependencyListOrder, args...)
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
	where, args := dependencyWhere(ctx, query)
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.DependencySummary, error) {
		summary := control.DependencySummary{BySeverity: control.NewSeverityCounts()}
		var critical, high, medium, low, unknown int
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*),
				COUNT(*) FILTER (WHERE d.severity_rank > 0),
				COUNT(*) FILTER (WHERE d.known_exploited),
				COUNT(*) FILTER (WHERE d.severity_rank = 5),
				COUNT(*) FILTER (WHERE d.severity_rank = 4),
				COUNT(*) FILTER (WHERE d.severity_rank = 3),
				COUNT(*) FILTER (WHERE d.severity_rank = 2),
				COUNT(*) FILTER (WHERE d.severity_rank = 1)
			FROM application_dependencies d`+where, args...).Scan(&summary.DependencyCount, &summary.VulnerableCount, &summary.KnownExploitedCount, &critical, &high, &medium, &low, &unknown); err != nil {
			return control.DependencySummary{}, err
		}
		summary.BySeverity["critical"], summary.BySeverity["high"], summary.BySeverity["medium"], summary.BySeverity["low"], summary.BySeverity["unknown"] = critical, high, medium, low, unknown
		ecosystems := map[string]int{}
		if err := scanCounts(ctx, tx, `
			SELECT d.ecosystem, COUNT(*) FROM application_dependencies d`+whereClauseWith(where, "d.ecosystem <> ''")+` GROUP BY d.ecosystem`, ecosystems, args...); err != nil {
			return control.DependencySummary{}, err
		}
		summary.ByEcosystem = control.SortedEcosystemCounts(ecosystems)
		return summary, nil
	})
}

// baselineWhere is the filter set the lists of findings and of checks share:
// the live applications the caller may see (the context's scope), then the
// query's filters.
func baselineWhere(ctx context.Context, query control.BaselineFindingQuery) (string, []any) {
	clauses, args := tenancy.FromContext(ctx).PostgreSQL("f.application_id", []string{liveApplicationOf("f")}, nil)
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
	if query.CheckID != "" {
		add("f.check_id = $%d", query.CheckID)
	}
	if query.Q != "" {
		add("(strpos(lower(f.title), lower($%[1]d)) > 0 OR strpos(lower(f.check_id), lower($%[1]d)) > 0 OR strpos(lower(f.resource), lower($%[1]d)) > 0)", query.Q)
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// baselineSeverityOrder sorts findings or checks f, the most severe first.
const baselineSeverityOrder = `CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`

func (s *Store) ListBaselineChecks(ctx context.Context, query control.BaselineFindingQuery) (control.BaselineCheckPage, error) {
	query, err := control.NormalizeBaselineFindingQuery(query)
	if err != nil {
		return control.BaselineCheckPage{}, err
	}
	where, args := baselineWhere(ctx, query)
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.BaselineCheckPage, error) {
		page := control.BaselineCheckPage{Items: []control.BaselineCheck{}}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT f.check_id) FROM baseline_findings f`+where, args...).Scan(&page.Total); err != nil {
			return control.BaselineCheckPage{}, err
		}
		listArgs := append(args[:len(args):len(args)], query.Limit, query.Offset)
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
			SELECT f.check_id, f.title, f.category, f.severity, f.remediation, f.failed, f.warning, f.passed, f.suppressed, f.observed_at
			FROM (
				SELECT f.check_id, f.title, f.category, f.severity, f.observed_at,
					FIRST_VALUE(f.remediation) OVER (findings ORDER BY f.remediation = '', f.observed_at DESC, f.id DESC) AS remediation,
					COUNT(*) FILTER (WHERE f.status = 'failed') OVER findings AS failed,
					COUNT(*) FILTER (WHERE f.status = 'warning') OVER findings AS warning,
					COUNT(*) FILTER (WHERE f.status = 'passed') OVER findings AS passed,
					COUNT(*) FILTER (WHERE f.status = 'suppressed') OVER findings AS suppressed,
					ROW_NUMBER() OVER (findings ORDER BY f.observed_at DESC, f.id DESC) AS recency
				FROM baseline_findings f%s
				WINDOW findings AS (PARTITION BY f.check_id)
			) f
			WHERE f.recency = 1
			ORDER BY CASE WHEN f.failed > 0 THEN 0 WHEN f.warning > 0 THEN 1 ELSE 2 END, `+baselineSeverityOrder+`,
				f.failed DESC, f.warning DESC, f.check_id COLLATE "C"
			LIMIT $%d OFFSET $%d`, where, len(args)+1, len(args)+2), listArgs...)
		if err != nil {
			return control.BaselineCheckPage{}, err
		}
		defer rows.Close()
		for rows.Next() {
			var check control.BaselineCheck
			if err := rows.Scan(&check.CheckID, &check.Title, &check.Category, &check.Severity, &check.Remediation,
				&check.Failed, &check.Warning, &check.Passed, &check.Suppressed, &check.ObservedAt); err != nil {
				return control.BaselineCheckPage{}, err
			}
			page.Items = append(page.Items, check)
		}
		return page, rows.Err()
	})
}

func (s *Store) ListBaselineFindings(ctx context.Context, query control.BaselineFindingQuery) (control.BaselineFindingPage, error) {
	query, err := control.NormalizeBaselineFindingQuery(query)
	if err != nil {
		return control.BaselineFindingPage{}, err
	}
	where, args := baselineWhere(ctx, query)
	return within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.BaselineFindingPage, error) {
		page := control.BaselineFindingPage{Items: []control.BaselineFinding{}}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM baseline_findings f`+where, args...).Scan(&page.Total); err != nil {
			return control.BaselineFindingPage{}, err
		}
		listArgs := append(args[:len(args):len(args)], query.Limit, query.Offset)
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
			SELECT `+baselineColumns+`
			FROM `+baselineFrom+`%s
			ORDER BY `+baselineSeverityOrder+`,
				CASE f.status WHEN 'failed' THEN 0 WHEN 'warning' THEN 1 WHEN 'passed' THEN 2 ELSE 3 END,
				f.check_id COLLATE "C", f.resource COLLATE "C", f.agent_id COLLATE "C"
			LIMIT $%d OFFSET $%d`, where, len(args)+1, len(args)+2), listArgs...)
		if err != nil {
			return control.BaselineFindingPage{}, err
		}
		defer rows.Close()
		for rows.Next() {
			finding, err := scanBaselineFinding(rows)
			if err != nil {
				return control.BaselineFindingPage{}, err
			}
			page.Items = append(page.Items, finding)
		}
		return page, rows.Err()
	})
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
