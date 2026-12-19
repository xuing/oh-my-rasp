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

func (s *Store) IngestDependency(ctx context.Context, dep control.Dependency) (control.Dependency, error) {
	dep = control.NormalizeDependency(dep)
	if strings.TrimSpace(dep.Name) == "" {
		return control.Dependency{}, fmt.Errorf("%w: dependency name is required", control.ErrInvalid)
	}
	dep.ID = control.NewID("dep")
	if dep.ObservedAt.IsZero() {
		dep.ObservedAt = s.now().UTC()
	}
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
	var agentID any
	var environmentID string
	if dep.AgentID != "" {
		agentEnv, err := s.agentEnvironmentID(ctx, dep.AgentID)
		if err != nil && !errors.Is(err, control.ErrNotFound) {
			return control.Dependency{}, err
		}
		if err == nil {
			agentID = dep.AgentID
			environmentID = agentEnv
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.Dependency{}, err
	}
	defer rollback(tx)
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO dependency_inventory (
			id, application_id, agent_id, name, version, ecosystem,
			package_path, licenses, vulnerabilities, first_observed_at, last_observed_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10, $10)
		ON CONFLICT (application_id, name, version, ecosystem)
		DO UPDATE SET
			agent_id = COALESCE(EXCLUDED.agent_id, dependency_inventory.agent_id),
			package_path = EXCLUDED.package_path,
			licenses = EXCLUDED.licenses,
			vulnerabilities = EXCLUDED.vulnerabilities,
			last_observed_at = EXCLUDED.last_observed_at
		RETURNING id
	`, dep.ID, dep.ApplicationID, agentID, dep.Name, dep.Version, dep.Ecosystem, dep.PackagePath, string(licensesJSON), string(vulnerabilitiesJSON), dep.ObservedAt.UTC()).Scan(&dep.ID); err != nil {
		return control.Dependency{}, mapConstraintError(err)
	}
	if err := s.audit(ctx, tx, auditActorForAgent(dep.AgentID), "dependency.ingest", dep.ID, map[string]any{
		"application_id":  dep.ApplicationID,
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
		_ = s.analytics.IngestDependency(ctx, dep, environmentID)
	}
	return dep, nil
}

func (s *Store) IngestBaselineFinding(ctx context.Context, finding control.BaselineFinding) (control.BaselineFinding, error) {
	finding = control.NormalizeBaselineFinding(finding)
	if finding.CheckID == "" || finding.Title == "" || finding.ApplicationID == "" || finding.EnvironmentID == "" || finding.AgentID == "" {
		return control.BaselineFinding{}, fmt.Errorf("%w: baseline finding scope, check, and title are required", control.ErrInvalid)
	}
	if finding.ObservedAt.IsZero() {
		finding.ObservedAt = s.now().UTC()
	}
	finding.ID = control.NewID("bsl")
	attributes, err := json.Marshal(emptyMap(finding.Attributes))
	if err != nil {
		return control.BaselineFinding{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.BaselineFinding{}, err
	}
	defer rollback(tx)
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO baseline_findings (
			id, application_id, environment_id, agent_id, check_id, title, category,
			severity, status, resource, remediation, attributes, observed_at, ingested_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb, $13, $14)
		ON CONFLICT (application_id, environment_id, agent_id, check_id, resource)
		DO UPDATE SET
			id = EXCLUDED.id,
			title = EXCLUDED.title,
			category = EXCLUDED.category,
			severity = EXCLUDED.severity,
			status = EXCLUDED.status,
			remediation = EXCLUDED.remediation,
			attributes = EXCLUDED.attributes,
			observed_at = EXCLUDED.observed_at,
			ingested_at = EXCLUDED.ingested_at
		RETURNING id
	`, finding.ID, finding.ApplicationID, finding.EnvironmentID, finding.AgentID, finding.CheckID, finding.Title, finding.Category, finding.Severity, finding.Status, finding.Resource, finding.Remediation, string(attributes), finding.ObservedAt.UTC(), s.now().UTC()).Scan(&finding.ID); err != nil {
		return control.BaselineFinding{}, mapConstraintError(err)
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

func (s *Store) ListDependencies(ctx context.Context, query control.DependencyQuery) ([]control.Dependency, error) {
	query = control.NormalizeDependencyQuery(query)
	sqlQuery := `
		SELECT id, application_id, COALESCE(agent_id, ''), name, version, ecosystem, package_path, licenses::text, vulnerabilities::text, last_observed_at
		FROM dependency_inventory
	`
	where, args := query.Scope.PostgreSQL("application_id", []string{liveApplicationOf("dependency_inventory", 1)}, []any{s.organizationID})
	addFilter := func(column string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if query.ApplicationID != "" {
		addFilter("application_id", query.ApplicationID)
	}
	if query.AgentID != "" {
		addFilter("agent_id", query.AgentID)
	}
	if query.Name != "" {
		addFilter("name", query.Name)
	}
	if query.Ecosystem != "" {
		addFilter("ecosystem", query.Ecosystem)
	}
	if query.VulnerabilitySeverity != "" {
		selector, err := json.Marshal([]map[string]string{{"severity": query.VulnerabilitySeverity}})
		if err != nil {
			return nil, err
		}
		args = append(args, string(selector))
		where = append(where, fmt.Sprintf("vulnerabilities @> $%d::jsonb", len(args)))
	}
	if !query.ObservedAfter.IsZero() {
		args = append(args, query.ObservedAfter.UTC())
		where = append(where, fmt.Sprintf("last_observed_at >= $%d", len(args)))
	}
	if !query.ObservedBefore.IsZero() {
		args = append(args, query.ObservedBefore.UTC())
		where = append(where, fmt.Sprintf("last_observed_at <= $%d", len(args)))
	}
	if len(where) > 0 {
		sqlQuery += ` WHERE ` + strings.Join(where, " AND ")
	}
	args = append(args, query.Limit)
	sqlQuery += fmt.Sprintf(` ORDER BY last_observed_at DESC LIMIT $%d`, len(args))
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var dependencies []control.Dependency
	for rows.Next() {
		dep, err := scanDependencyRows(rows)
		if err != nil {
			return nil, err
		}
		dependencies = append(dependencies, dep)
	}
	return dependencies, rows.Err()
}

func (s *Store) DependencySummary(ctx context.Context, queries ...control.DependencyQuery) (control.DependencySummary, error) {
	query := control.NormalizeDependencyQuery(first(queries))
	summary := control.DependencySummary{
		DependenciesByEcosystem:   map[string]int{},
		VulnerabilitiesBySeverity: map[string]int{},
	}
	where, args := s.dependencySummaryScopeWhere(query)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dependency_inventory`+where, args...).Scan(&summary.DependencyCount); err != nil {
		return control.DependencySummary{}, err
	}
	vulnerableWhere := whereClauseWith(where, "jsonb_array_length(vulnerabilities) > 0")
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dependency_inventory`+vulnerableWhere, args...).Scan(&summary.VulnerableDependencyCount); err != nil {
		return control.DependencySummary{}, err
	}
	knownExploitedWhere := whereClauseWith(where, "COALESCE((vulnerability->>'known_exploited')::boolean, false)")
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM dependency_inventory, jsonb_array_elements(vulnerabilities) AS vulnerability
	`+knownExploitedWhere, args...).Scan(&summary.KnownExploitedCount); err != nil {
		return control.DependencySummary{}, err
	}
	ecosystemWhere := whereClauseWith(where, "ecosystem <> ''")
	if err := scanCounts(ctx, s.db, `
		SELECT ecosystem, COUNT(*)
		FROM dependency_inventory
	`+ecosystemWhere+`
		GROUP BY ecosystem
		ORDER BY COUNT(*) DESC, ecosystem ASC
	`, summary.DependenciesByEcosystem, args...); err != nil {
		return control.DependencySummary{}, err
	}
	vulnerabilityWhere := whereClauseWith(where, "COALESCE(vulnerability->>'severity', '') <> ''")
	if err := scanCounts(ctx, s.db, `
		SELECT vulnerability->>'severity', COUNT(*)
		FROM dependency_inventory, jsonb_array_elements(vulnerabilities) AS vulnerability
	`+vulnerabilityWhere+`
		GROUP BY vulnerability->>'severity'
		ORDER BY COUNT(*) DESC, vulnerability->>'severity' ASC
	`, summary.VulnerabilitiesBySeverity, args...); err != nil {
		return control.DependencySummary{}, err
	}
	return summary, nil
}

func (s *Store) ListBaselineFindings(ctx context.Context, query control.BaselineFindingQuery) ([]control.BaselineFinding, error) {
	query = control.NormalizeBaselineFindingQuery(query)
	sqlQuery := `
		SELECT id, application_id, environment_id, agent_id, check_id, title, category,
			severity, status, resource, remediation, attributes::text, observed_at
		FROM baseline_findings
	`
	where, args := query.Scope.PostgreSQL("application_id", []string{liveApplicationOf("baseline_findings", 1)}, []any{s.organizationID})
	addFilter := func(column string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if query.ApplicationID != "" {
		addFilter("application_id", query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		addFilter("environment_id", query.EnvironmentID)
	}
	if query.AgentID != "" {
		addFilter("agent_id", query.AgentID)
	}
	if query.Severity != "" {
		addFilter("severity", query.Severity)
	}
	if query.Status != "" {
		addFilter("status", query.Status)
	}
	if query.Category != "" {
		addFilter("category", query.Category)
	}
	if !query.ObservedAfter.IsZero() {
		args = append(args, query.ObservedAfter.UTC())
		where = append(where, fmt.Sprintf("observed_at >= $%d", len(args)))
	}
	if !query.ObservedBefore.IsZero() {
		args = append(args, query.ObservedBefore.UTC())
		where = append(where, fmt.Sprintf("observed_at <= $%d", len(args)))
	}
	if len(where) > 0 {
		sqlQuery += ` WHERE ` + strings.Join(where, " AND ")
	}
	args = append(args, query.Limit)
	sqlQuery += fmt.Sprintf(` ORDER BY observed_at DESC LIMIT $%d`, len(args))
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findings := []control.BaselineFinding{}
	for rows.Next() {
		finding, err := scanBaselineFindingRows(rows)
		if err != nil {
			return nil, err
		}
		findings = append(findings, finding)
	}
	return findings, rows.Err()
}

func scanDependencyRows(rows *sql.Rows) (control.Dependency, error) {
	var dep control.Dependency
	var licensesJSON string
	var vulnerabilitiesJSON string
	if err := rows.Scan(
		&dep.ID,
		&dep.ApplicationID,
		&dep.AgentID,
		&dep.Name,
		&dep.Version,
		&dep.Ecosystem,
		&dep.PackagePath,
		&licensesJSON,
		&vulnerabilitiesJSON,
		&dep.ObservedAt,
	); err != nil {
		return control.Dependency{}, err
	}
	if err := json.Unmarshal([]byte(licensesJSON), &dep.Licenses); err != nil {
		return control.Dependency{}, err
	}
	if err := json.Unmarshal([]byte(vulnerabilitiesJSON), &dep.Vulnerabilities); err != nil {
		return control.Dependency{}, err
	}
	return dep, nil
}

func scanBaselineFindingRows(rows *sql.Rows) (control.BaselineFinding, error) {
	var finding control.BaselineFinding
	var attributes string
	if err := rows.Scan(
		&finding.ID,
		&finding.ApplicationID,
		&finding.EnvironmentID,
		&finding.AgentID,
		&finding.CheckID,
		&finding.Title,
		&finding.Category,
		&finding.Severity,
		&finding.Status,
		&finding.Resource,
		&finding.Remediation,
		&attributes,
		&finding.ObservedAt,
	); err != nil {
		return control.BaselineFinding{}, err
	}
	if err := json.Unmarshal([]byte(attributes), &finding.Attributes); err != nil {
		return control.BaselineFinding{}, err
	}
	return finding, nil
}

func (s *Store) dependencySummaryScopeWhere(query control.DependencyQuery) (string, []any) {
	clauses, args := query.Scope.PostgreSQL("application_id", []string{liveApplicationOf("dependency_inventory", 1)}, []any{s.organizationID})
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		clauses = append(clauses, fmt.Sprintf("application_id = $%d", len(args)))
	}
	if query.AgentID != "" {
		args = append(args, query.AgentID)
		clauses = append(clauses, fmt.Sprintf("agent_id = $%d", len(args)))
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}
