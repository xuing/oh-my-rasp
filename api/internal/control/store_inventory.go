package control

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
)

func (s *MemoryStore) IngestDependency(_ context.Context, dep Dependency) (Dependency, error) {
	dep = NormalizeDependency(dep)
	if dep.Name == "" {
		return Dependency{}, fmt.Errorf("%w: dependency name is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dep.ID = newID("dep")
	if dep.ObservedAt.IsZero() {
		dep.ObservedAt = s.now()
	}
	s.dependencies[dep.ID] = dep
	s.audit(actorIDForAgent(dep.AgentID), "dependency.ingest", dep.ID, map[string]any{
		"application_id": dep.ApplicationID,
		"ecosystem":      dep.Ecosystem,
		"package_path":   dep.PackagePath,
		"name":           dep.Name,
		"version":        dep.Version,
	})
	return dep, nil
}

func (s *MemoryStore) IngestBaselineFinding(_ context.Context, finding BaselineFinding) (BaselineFinding, error) {
	finding = NormalizeBaselineFinding(finding)
	if finding.CheckID == "" || finding.Title == "" || finding.ApplicationID == "" || finding.EnvironmentID == "" || finding.AgentID == "" {
		return BaselineFinding{}, fmt.Errorf("%w: baseline finding scope, check, and title are required", ErrInvalid)
	}
	if !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, finding.Severity) {
		return BaselineFinding{}, fmt.Errorf("%w: unsupported baseline severity", ErrInvalid)
	}
	if !slices.Contains([]string{"failed", "warning", "passed", "suppressed"}, finding.Status) {
		return BaselineFinding{}, fmt.Errorf("%w: unsupported baseline status", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	finding.ID = newID("bsl")
	if finding.ObservedAt.IsZero() {
		finding.ObservedAt = s.now()
	}
	s.baselineFindings[finding.ID] = finding
	s.audit(actorIDForAgent(finding.AgentID), "baseline.ingest", finding.ID, map[string]any{
		"application_id": finding.ApplicationID,
		"environment_id": finding.EnvironmentID,
		"agent_id":       finding.AgentID,
		"check_id":       finding.CheckID,
		"severity":       finding.Severity,
		"status":         finding.Status,
	})
	return finding, nil
}

func (s *MemoryStore) ListDependencies(_ context.Context, query DependencyQuery) ([]Dependency, error) {
	query = NormalizeDependencyQuery(query)
	s.mu.RLock()
	defer s.mu.RUnlock()
	dependencies := make([]Dependency, 0, len(s.dependencies))
	for _, dep := range s.dependencies {
		if s.liveApplicationLocked(dep.ApplicationID) && DependencyMatchesQuery(dep, query) {
			dependencies = append(dependencies, dep)
		}
	}
	sort.Slice(dependencies, func(i, j int) bool { return dependencies[i].ObservedAt.After(dependencies[j].ObservedAt) })
	if len(dependencies) > query.Limit {
		dependencies = dependencies[:query.Limit]
	}
	return dependencies, nil
}

func (s *MemoryStore) DependencySummary(_ context.Context, queries ...DependencyQuery) (DependencySummary, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	summary := DependencySummary{
		DependenciesByEcosystem:   map[string]int{},
		VulnerabilitiesBySeverity: map[string]int{},
	}
	for _, dep := range s.dependencies {
		if !s.liveApplicationLocked(dep.ApplicationID) || !query.Scope.Matches(dep.ApplicationID, query.ApplicationID) {
			continue
		}
		if query.AgentID != "" && dep.AgentID != query.AgentID {
			continue
		}
		summary.DependencyCount++
		incrementIfPresent(summary.DependenciesByEcosystem, dep.Ecosystem)
		if len(dep.Vulnerabilities) > 0 {
			summary.VulnerableDependencyCount++
		}
		for _, vulnerability := range dep.Vulnerabilities {
			incrementIfPresent(summary.VulnerabilitiesBySeverity, vulnerability.Severity)
			if vulnerability.KnownExploited {
				summary.KnownExploitedCount++
			}
		}
	}
	return summary, nil
}

func NormalizeDependencyQuery(query DependencyQuery) DependencyQuery {
	query.ApplicationID = strings.TrimSpace(query.ApplicationID)
	query.AgentID = strings.TrimSpace(query.AgentID)
	query.VulnerabilitySeverity = strings.ToLower(strings.TrimSpace(query.VulnerabilitySeverity))
	query.Limit = listLimit(query.Limit)
	return query
}

func DependencyMatchesQuery(dep Dependency, query DependencyQuery) bool {
	if !query.Scope.Matches(dep.ApplicationID, query.ApplicationID) {
		return false
	}
	if query.AgentID != "" && dep.AgentID != query.AgentID {
		return false
	}
	if query.Name != "" && dep.Name != query.Name {
		return false
	}
	if query.Ecosystem != "" && dep.Ecosystem != query.Ecosystem {
		return false
	}
	if query.VulnerabilitySeverity != "" && !DependencyHasVulnerabilitySeverity(dep, query.VulnerabilitySeverity) {
		return false
	}
	if !query.ObservedAfter.IsZero() && dep.ObservedAt.Before(query.ObservedAfter) {
		return false
	}
	if !query.ObservedBefore.IsZero() && dep.ObservedAt.After(query.ObservedBefore) {
		return false
	}
	return true
}

func (s *MemoryStore) ListBaselineFindings(_ context.Context, query BaselineFindingQuery) ([]BaselineFinding, error) {
	query = NormalizeBaselineFindingQuery(query)
	s.mu.RLock()
	defer s.mu.RUnlock()
	findings := make([]BaselineFinding, 0, len(s.baselineFindings))
	for _, finding := range s.baselineFindings {
		if s.liveApplicationLocked(finding.ApplicationID) && BaselineFindingMatchesQuery(finding, query) {
			findings = append(findings, finding)
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].ObservedAt.After(findings[j].ObservedAt) })
	if len(findings) > query.Limit {
		findings = findings[:query.Limit]
	}
	return findings, nil
}

func NormalizeDependency(dep Dependency) Dependency {
	dep.ApplicationID = strings.TrimSpace(dep.ApplicationID)
	dep.AgentID = strings.TrimSpace(dep.AgentID)
	dep.Name = strings.TrimSpace(dep.Name)
	dep.Version = strings.TrimSpace(dep.Version)
	dep.Ecosystem = strings.ToLower(strings.TrimSpace(dep.Ecosystem))
	dep.PackagePath = strings.TrimSpace(dep.PackagePath)
	dep.Licenses = normalizeStringList(dep.Licenses)
	dep.Vulnerabilities = normalizeDependencyVulnerabilities(dep.Vulnerabilities)
	return dep
}

func DependencyHasVulnerabilitySeverity(dep Dependency, severity string) bool {
	severity = strings.ToLower(strings.TrimSpace(severity))
	if severity == "" {
		return true
	}
	for _, vulnerability := range dep.Vulnerabilities {
		if strings.ToLower(strings.TrimSpace(vulnerability.Severity)) == severity {
			return true
		}
	}
	return false
}

func NormalizeBaselineFinding(finding BaselineFinding) BaselineFinding {
	finding.ApplicationID = strings.TrimSpace(finding.ApplicationID)
	finding.EnvironmentID = strings.TrimSpace(finding.EnvironmentID)
	finding.AgentID = strings.TrimSpace(finding.AgentID)
	finding.CheckID = strings.TrimSpace(finding.CheckID)
	finding.Title = strings.TrimSpace(finding.Title)
	finding.Category = strings.ToLower(strings.TrimSpace(finding.Category))
	if finding.Category == "" {
		finding.Category = "runtime"
	}
	finding.Severity = strings.ToLower(strings.TrimSpace(finding.Severity))
	finding.Status = strings.ToLower(strings.TrimSpace(finding.Status))
	finding.Resource = strings.TrimSpace(finding.Resource)
	finding.Remediation = strings.TrimSpace(finding.Remediation)
	if finding.Attributes == nil {
		finding.Attributes = map[string]any{}
	}
	return finding
}

func NormalizeBaselineFindingQuery(query BaselineFindingQuery) BaselineFindingQuery {
	query.Severity = strings.ToLower(strings.TrimSpace(query.Severity))
	query.Status = strings.ToLower(strings.TrimSpace(query.Status))
	query.Category = strings.ToLower(strings.TrimSpace(query.Category))
	query.Limit = listLimit(query.Limit)
	return query
}

func BaselineFindingMatchesQuery(finding BaselineFinding, query BaselineFindingQuery) bool {
	if !query.Scope.Matches(finding.ApplicationID, query.ApplicationID) {
		return false
	}
	if query.EnvironmentID != "" && finding.EnvironmentID != query.EnvironmentID {
		return false
	}
	if query.AgentID != "" && finding.AgentID != query.AgentID {
		return false
	}
	if query.Severity != "" && finding.Severity != query.Severity {
		return false
	}
	if query.Status != "" && finding.Status != query.Status {
		return false
	}
	if query.Category != "" && finding.Category != query.Category {
		return false
	}
	if !query.ObservedAfter.IsZero() && finding.ObservedAt.Before(query.ObservedAfter) {
		return false
	}
	if !query.ObservedBefore.IsZero() && finding.ObservedAt.After(query.ObservedBefore) {
		return false
	}
	return true
}

func normalizeDependencyVulnerabilities(vulnerabilities []DependencyVulnerability) []DependencyVulnerability {
	if len(vulnerabilities) == 0 {
		return nil
	}
	result := make([]DependencyVulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		vulnerability.ID = strings.TrimSpace(vulnerability.ID)
		vulnerability.Severity = strings.ToLower(strings.TrimSpace(vulnerability.Severity))
		vulnerability.FixedVersion = strings.TrimSpace(vulnerability.FixedVersion)
		if vulnerability.ID == "" && vulnerability.Severity == "" {
			continue
		}
		result = append(result, vulnerability)
	}
	return result
}
