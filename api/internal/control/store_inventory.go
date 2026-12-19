package control

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Severity ranks order dependencies by their worst vulnerability. Rank 0 is
// "no vulnerability"; a vulnerability whose severity is none of the four
// known ones ranks as unknown, below low, so it is still counted as risk.
const (
	severityRankNone     = 0
	severityRankUnknown  = 1
	severityRankLow      = 2
	severityRankMedium   = 3
	severityRankHigh     = 4
	severityRankCritical = 5
)

const (
	inventoryDefaultLimit = 100
	inventoryMaxLimit     = 500
	inventoryMaxQuery     = 200
	inventoryMaxEcosystem = 50
)

var (
	vulnerabilitySeverities = []string{"critical", "high", "medium", "low"}
	baselineSeverities      = []string{"critical", "high", "medium", "low", "info"}
	baselineStatuses        = []string{"failed", "warning", "passed", "suppressed"}
)

// SeverityRank is the rank of a vulnerability severity name; names other
// than critical, high, medium and low rank as unknown.
func SeverityRank(severity string) int {
	switch severity {
	case "critical":
		return severityRankCritical
	case "high":
		return severityRankHigh
	case "medium":
		return severityRankMedium
	case "low":
		return severityRankLow
	}
	return severityRankUnknown
}

func severityOfRank(rank int) string {
	switch rank {
	case severityRankCritical:
		return "critical"
	case severityRankHigh:
		return "high"
	case severityRankMedium:
		return "medium"
	case severityRankLow:
		return "low"
	case severityRankUnknown:
		return "unknown"
	}
	return ""
}

// Assess sorts the vulnerabilities (highest severity, then CVSS, then id) and
// computes MaxSeverity and KnownExploited from all of them, so no reader has
// to trust the order the reporter used. A dependency without vulnerabilities
// has no MaxSeverity.
func (d *Dependency) Assess() {
	slices.SortStableFunc(d.Vulnerabilities, compareVulnerabilities)
	rank := severityRankNone
	d.KnownExploited = false
	for _, vulnerability := range d.Vulnerabilities {
		rank = max(rank, SeverityRank(vulnerability.Severity))
		d.KnownExploited = d.KnownExploited || vulnerability.KnownExploited
	}
	d.MaxSeverity = severityOfRank(rank)
}

// SeverityRank is the rank of the dependency's worst vulnerability, 0 for
// none. Assess must have run.
func (d Dependency) SeverityRank() int {
	if d.MaxSeverity == "" {
		return severityRankNone
	}
	return SeverityRank(d.MaxSeverity)
}

// MaxCVSS is the highest CVSS score among the vulnerabilities, 0 for none.
func (d Dependency) MaxCVSS() float64 {
	score := 0.0
	for _, vulnerability := range d.Vulnerabilities {
		score = max(score, vulnerability.CVSS)
	}
	return score
}

func compareVulnerabilities(a, b DependencyVulnerability) int {
	if byRank := SeverityRank(b.Severity) - SeverityRank(a.Severity); byRank != 0 {
		return byRank
	}
	switch {
	case a.CVSS > b.CVSS:
		return -1
	case a.CVSS < b.CVSS:
		return 1
	}
	return strings.Compare(a.ID, b.ID)
}

// NormalizeDependency trims and lowercases what reporters send and sorts the
// vulnerabilities. Every reported vulnerability is kept as reported, repeated
// ids included, since the copies can carry different remediation; only a CVSS
// score outside 0 to 10 means "no score".
func NormalizeDependency(dep Dependency) Dependency {
	dep.ApplicationID = strings.TrimSpace(dep.ApplicationID)
	dep.EnvironmentID = strings.TrimSpace(dep.EnvironmentID)
	dep.AgentID = strings.TrimSpace(dep.AgentID)
	dep.Name = strings.TrimSpace(dep.Name)
	dep.Version = strings.TrimSpace(dep.Version)
	dep.Ecosystem = strings.ToLower(strings.TrimSpace(dep.Ecosystem))
	dep.PackagePath = strings.TrimSpace(dep.PackagePath)
	dep.Licenses = normalizeStringList(dep.Licenses)
	dep.Vulnerabilities = normalizeDependencyVulnerabilities(dep.Vulnerabilities)
	dep.Assess()
	return dep
}

func normalizeDependencyVulnerabilities(vulnerabilities []DependencyVulnerability) []DependencyVulnerability {
	var result []DependencyVulnerability
	for _, vulnerability := range vulnerabilities {
		vulnerability.ID = strings.TrimSpace(vulnerability.ID)
		vulnerability.Severity = strings.ToLower(strings.TrimSpace(vulnerability.Severity))
		vulnerability.FixedVersion = strings.TrimSpace(vulnerability.FixedVersion)
		if vulnerability.ID == "" && vulnerability.Severity == "" {
			continue
		}
		if vulnerability.CVSS < 0 || vulnerability.CVSS > 10 || math.IsNaN(vulnerability.CVSS) {
			vulnerability.CVSS = 0
		}
		result = append(result, vulnerability)
	}
	slices.SortStableFunc(result, compareVulnerabilities)
	return result
}

// ValidateDependency refuses a report with nothing to identify the package.
func ValidateDependency(dep Dependency) error {
	if dep.Name == "" {
		return fmt.Errorf("%w: dependency name is required", ErrInvalid)
	}
	return nil
}

// ObservationTime is the instant a report is stored under: the reporter's, or
// now when it sent none, cut to the microsecond because that is all PostgreSQL
// keeps. Both stores apply it before they compare, persist or answer, so two
// instants closer than that are equal everywhere, the later arrival wins, and
// an answer equals what a later read returns.
func ObservationTime(observed time.Time, now func() time.Time) time.Time {
	if observed.IsZero() {
		observed = now()
	}
	return observed.UTC().Truncate(time.Microsecond)
}

// AdoptsUnattributedDependency says whether a report from an environment takes
// over the package's unattributed row: only when it is newer than that row.
// An older report has its own row and leaves the unattributed one for a report
// that can claim it, so the rows two environments end with do not depend on
// which of them reports first.
func AdoptsUnattributedDependency(reportObserved, rowObserved time.Time) bool {
	return reportObserved.After(rowObserved)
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

// ValidateBaselineFinding checks what the database would otherwise refuse
// with a constraint error, so both stores answer a bad report alike.
func ValidateBaselineFinding(finding BaselineFinding) error {
	if finding.CheckID == "" || finding.Title == "" || finding.ApplicationID == "" || finding.EnvironmentID == "" || finding.AgentID == "" {
		return fmt.Errorf("%w: baseline finding scope, check, and title are required", ErrInvalid)
	}
	if !slices.Contains(baselineSeverities, finding.Severity) {
		return fmt.Errorf("%w: unsupported baseline severity", ErrInvalid)
	}
	if !slices.Contains(baselineStatuses, finding.Status) {
		return fmt.Errorf("%w: unsupported baseline status", ErrInvalid)
	}
	return nil
}

// NormalizeDependencyQuery validates the filters as the caller sent them, then
// trims them and applies the default page. The contract's enums are case
// sensitive and its length limits count what was sent, so checking after
// normalizing would accept values the contract forbids. Both stores call it,
// so every caller gets the same answer.
func NormalizeDependencyQuery(query DependencyQuery) (DependencyQuery, error) {
	var fields []FieldError
	fields = checkLength(fields, "/q", query.Q, inventoryMaxQuery)
	fields = checkLength(fields, "/ecosystem", query.Ecosystem, inventoryMaxEcosystem)
	fields = checkEnum(fields, "/min_severity", query.MinSeverity, vulnerabilitySeverities)
	query.Limit, query.Offset, fields = normalizePaging(query.Limit, query.Offset, fields)
	if len(fields) > 0 {
		return DependencyQuery{}, ValidationError{Fields: fields}
	}
	query.ApplicationID = strings.TrimSpace(query.ApplicationID)
	query.EnvironmentID = strings.TrimSpace(query.EnvironmentID)
	query.Q = strings.TrimSpace(query.Q)
	query.Ecosystem = strings.ToLower(strings.TrimSpace(query.Ecosystem))
	return query, nil
}

// NormalizeBaselineFindingQuery is NormalizeDependencyQuery for findings.
func NormalizeBaselineFindingQuery(query BaselineFindingQuery) (BaselineFindingQuery, error) {
	var fields []FieldError
	fields = checkLength(fields, "/q", query.Q, inventoryMaxQuery)
	fields = checkEnum(fields, "/severity", query.Severity, baselineSeverities)
	fields = checkEnum(fields, "/status", query.Status, baselineStatuses)
	query.Limit, query.Offset, fields = normalizePaging(query.Limit, query.Offset, fields)
	if len(fields) > 0 {
		return BaselineFindingQuery{}, ValidationError{Fields: fields}
	}
	query.ApplicationID = strings.TrimSpace(query.ApplicationID)
	query.EnvironmentID = strings.TrimSpace(query.EnvironmentID)
	query.Q = strings.TrimSpace(query.Q)
	return query, nil
}

// checkLength holds a value to the contract's maxLength as it was submitted:
// a caller that trims afterwards still answers for the padding it sent.
func checkLength(fields []FieldError, path, value string, limit int) []FieldError {
	if utf8.RuneCountInString(value) > limit {
		return append(fields, FieldError{Path: path, Code: FieldTooLong, Message: fmt.Sprintf("must be at most %d characters", limit)})
	}
	return fields
}

func checkEnum(fields []FieldError, path, value string, allowed []string) []FieldError {
	if value == "" || slices.Contains(allowed, value) {
		return fields
	}
	return append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must be " + joinWithOr(allowed)})
}

func joinWithOr(words []string) string {
	last := len(words) - 1
	return strings.Join(words[:last], ", ") + " or " + words[last]
}

func normalizePaging(limit, offset int, fields []FieldError) (int, int, []FieldError) {
	switch {
	case limit == 0:
		limit = inventoryDefaultLimit
	case limit < 1 || limit > inventoryMaxLimit:
		fields = append(fields, FieldError{Path: "/limit", Code: FieldOutOfRange, Message: "must be between 1 and 500"})
	}
	if offset < 0 {
		fields = append(fields, FieldError{Path: "/offset", Code: FieldOutOfRange, Message: "must be 0 or more"})
	}
	return limit, offset, fields
}

// InventoryPaging resolves the limit and offset a request carried, nil when
// absent, against the contract's bounds.
func InventoryPaging(limit, offset *int) (int, int, error) {
	l, o := 0, 0
	if limit != nil {
		l = *limit
		if l == 0 {
			l = -1 // an explicit 0 is out of range, not "use the default"
		}
	}
	if offset != nil {
		o = *offset
	}
	_, _, fields := normalizePaging(l, o, nil)
	if len(fields) > 0 {
		return 0, 0, ValidationError{Fields: fields}
	}
	if l == 0 {
		l = inventoryDefaultLimit
	}
	return l, o, nil
}

// dependencyMatches applies the filter set of a normalized query.
func dependencyMatches(dep Dependency, query DependencyQuery, scope tenancy.Scope) bool {
	if !scope.Matches(dep.ApplicationID, query.ApplicationID) {
		return false
	}
	if query.EnvironmentID != "" && dep.EnvironmentID != query.EnvironmentID {
		return false
	}
	if query.Q != "" && !strings.Contains(strings.ToLower(dep.Name), strings.ToLower(query.Q)) {
		return false
	}
	if query.Ecosystem != "" && dep.Ecosystem != query.Ecosystem {
		return false
	}
	if query.MinSeverity != "" && dep.SeverityRank() < SeverityRank(query.MinSeverity) {
		return false
	}
	if query.Vulnerable != nil && (dep.SeverityRank() > severityRankNone) != *query.Vulnerable {
		return false
	}
	if query.KnownExploited != nil && dep.KnownExploited != *query.KnownExploited {
		return false
	}
	return true
}

// compareDependencies is the list order: worst severity, then highest CVSS,
// then name; the rest breaks ties so paging never repeats or skips a row.
func compareDependencies(a, b Dependency) int {
	if byRank := b.SeverityRank() - a.SeverityRank(); byRank != 0 {
		return byRank
	}
	switch aScore, bScore := a.MaxCVSS(), b.MaxCVSS(); {
	case aScore > bScore:
		return -1
	case aScore < bScore:
		return 1
	}
	for _, order := range [][2]string{{a.Name, b.Name}, {a.Version, b.Version}, {a.Ecosystem, b.Ecosystem}, {a.EnvironmentID, b.EnvironmentID}, {a.ID, b.ID}} {
		if byText := strings.Compare(order[0], order[1]); byText != 0 {
			return byText
		}
	}
	return 0
}

func (s *MemoryStore) IngestDependency(_ context.Context, dep Dependency) (Dependency, error) {
	dep = NormalizeDependency(dep)
	if err := ValidateDependency(dep); err != nil {
		return Dependency{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dep.EnvironmentID = ""
	if dep.AgentID != "" {
		// The agent can have been deleted since the request was authorized.
		agent, ok := s.agents[dep.AgentID]
		if !ok || agent.ApplicationID != dep.ApplicationID {
			return Dependency{}, ErrAgentNotFound
		}
		dep.EnvironmentID = agent.EnvironmentID
	}
	dep.ObservedAt = ObservationTime(dep.ObservedAt, s.now)
	if id := s.dependencyRowFor(dep); id == "" {
		dep.ID = newID("dep")
	} else {
		previous := s.dependencies[id]
		// A report that was overtaken by a newer observation changes nothing;
		// at the same instant the later arrival wins.
		if previous.ObservedAt.After(dep.ObservedAt) {
			return cloneDependency(previous), nil
		}
		dep.ID = id
		if dep.AgentID == "" {
			dep.AgentID = previous.AgentID
		}
	}
	s.dependencies[dep.ID] = cloneDependency(dep)
	s.audit(actorIDForAgent(dep.AgentID), "dependency.ingest", dep.ID, map[string]any{
		"application_id": dep.ApplicationID,
		"environment_id": dep.EnvironmentID,
		"ecosystem":      dep.Ecosystem,
		"package_path":   dep.PackagePath,
		"name":           dep.Name,
		"version":        dep.Version,
	})
	return dep, nil
}

// dependencyRowFor is the id of the row a report updates, "" for a new one:
// the package's row in the report's environment or, for a report newer than
// it, the unattributed row recorded before environments were tracked. The
// caller holds the lock.
func (s *MemoryStore) dependencyRowFor(dep Dependency) string {
	unattributed := ""
	for _, existing := range s.dependencies {
		if existing.ApplicationID != dep.ApplicationID || existing.Name != dep.Name || existing.Version != dep.Version || existing.Ecosystem != dep.Ecosystem {
			continue
		}
		switch {
		case existing.EnvironmentID == dep.EnvironmentID:
			return existing.ID
		case existing.EnvironmentID == "" && AdoptsUnattributedDependency(dep.ObservedAt, existing.ObservedAt):
			unattributed = existing.ID
		}
	}
	return unattributed
}

func (s *MemoryStore) IngestBaselineFinding(_ context.Context, finding BaselineFinding) (BaselineFinding, error) {
	finding = NormalizeBaselineFinding(finding)
	if err := ValidateBaselineFinding(finding); err != nil {
		return BaselineFinding{}, err
	}
	attributes, err := canonicalAttributes(finding.Attributes)
	if err != nil {
		return BaselineFinding{}, fmt.Errorf("%w: baseline finding attributes must be JSON", ErrInvalid)
	}
	finding.Attributes = attributes
	s.mu.Lock()
	defer s.mu.Unlock()
	// The agent can have been deleted since the request was authorized.
	if _, ok := s.agents[finding.AgentID]; !ok {
		return BaselineFinding{}, ErrAgentNotFound
	}
	finding.ObservedAt = ObservationTime(finding.ObservedAt, s.now)
	// A finding is one row per agent, check and resource; re-reporting it
	// updates the row and keeps its id.
	finding.ID = newID("bsl")
	for _, existing := range s.baselineFindings {
		if existing.ApplicationID == finding.ApplicationID && existing.EnvironmentID == finding.EnvironmentID && existing.AgentID == finding.AgentID &&
			existing.CheckID == finding.CheckID && existing.Resource == finding.Resource {
			// As for dependencies, an overtaken report changes nothing.
			if existing.ObservedAt.After(finding.ObservedAt) {
				return s.enrichBaselineFinding(existing), nil
			}
			finding.ID = existing.ID
			break
		}
	}
	s.baselineFindings[finding.ID] = cloneBaselineFinding(finding)
	s.audit(actorIDForAgent(finding.AgentID), "baseline.ingest", finding.ID, map[string]any{
		"application_id": finding.ApplicationID,
		"environment_id": finding.EnvironmentID,
		"agent_id":       finding.AgentID,
		"check_id":       finding.CheckID,
		"severity":       finding.Severity,
		"status":         finding.Status,
	})
	return s.enrichBaselineFinding(finding), nil
}

// enrichBaselineFinding is a copy of the finding named by the agent that
// reported it. The names are always read from the agent, never kept from what a
// caller passed in, and only an agent of the finding's own application and
// environment lends them: the same ownership the SQL join checks. The caller
// holds the lock.
func (s *MemoryStore) enrichBaselineFinding(finding BaselineFinding) BaselineFinding {
	finding = cloneBaselineFinding(finding)
	finding.AgentHostname, finding.AgentAlias = "", ""
	if agent, ok := s.agents[finding.AgentID]; ok && agent.ApplicationID == finding.ApplicationID && agent.EnvironmentID == finding.EnvironmentID {
		finding.AgentHostname, finding.AgentAlias = agent.Hostname, agent.Alias
	}
	return finding
}

// cloneDependency copies what a stored or returned dependency holds by
// reference, so no caller can change the stored state through a result.
func cloneDependency(dep Dependency) Dependency {
	dep.Licenses = slices.Clone(dep.Licenses)
	dep.Vulnerabilities = slices.Clone(dep.Vulnerabilities)
	return dep
}

func cloneBaselineFinding(finding BaselineFinding) BaselineFinding {
	// What the store holds is already canonical JSON, which cannot fail to
	// round-trip.
	finding.Attributes, _ = canonicalAttributes(finding.Attributes)
	return finding
}

// canonicalAttributes is the attributes as PostgreSQL's JSONB would hold and
// return them: a JSON round trip. Typed containers (a []string, a
// map[string]string) become the decoded trees a read produces, so the stored
// value is exactly what the other store gives back, and nothing in it aliases
// what the caller passed.
func canonicalAttributes(attributes map[string]any) (map[string]any, error) {
	encoded, err := json.Marshal(attributes)
	if err != nil {
		return nil, err
	}
	var canonical map[string]any
	if err := json.Unmarshal(encoded, &canonical); err != nil {
		return nil, err
	}
	return canonical, nil
}

// forgetAgentInventory mirrors what deleting an agent does in Postgres: its
// dependencies stay without an agent and its baseline findings go. The
// caller holds the lock.
func (s *MemoryStore) forgetAgentInventory(agentID string) {
	for id, dep := range s.dependencies {
		if dep.AgentID == agentID {
			dep.AgentID = ""
			s.dependencies[id] = dep
		}
	}
	for id, finding := range s.baselineFindings {
		if finding.AgentID == agentID {
			delete(s.baselineFindings, id)
		}
	}
}

// matchingDependencies returns the dependencies a normalized query selects,
// in list order.
func (s *MemoryStore) matchingDependencies(ctx context.Context, query DependencyQuery) []Dependency {
	scope := tenancy.FromContext(ctx)
	s.mu.RLock()
	defer s.mu.RUnlock()
	matching := make([]Dependency, 0, len(s.dependencies))
	for _, dep := range s.dependencies {
		if s.liveApplicationLocked(dep.ApplicationID) && dependencyMatches(dep, query, scope) {
			matching = append(matching, dep)
		}
	}
	slices.SortFunc(matching, compareDependencies)
	return matching
}

func (s *MemoryStore) ListDependencies(ctx context.Context, query DependencyQuery) (DependencyPage, error) {
	query, err := NormalizeDependencyQuery(query)
	if err != nil {
		return DependencyPage{}, err
	}
	matching := s.matchingDependencies(ctx, query)
	page := DependencyPage{Total: len(matching), Items: []Dependency{}}
	if query.Offset < len(matching) {
		for _, dep := range matching[query.Offset:min(query.Offset+query.Limit, len(matching))] {
			page.Items = append(page.Items, cloneDependency(dep))
		}
	}
	return page, nil
}

func (s *MemoryStore) StreamDependencies(ctx context.Context, query DependencyQuery, visit func(Dependency) error) error {
	query, err := NormalizeDependencyQuery(query)
	if err != nil {
		return err
	}
	for _, dep := range s.matchingDependencies(ctx, query) {
		if err := visit(cloneDependency(dep)); err != nil {
			return err
		}
	}
	return nil
}

func (s *MemoryStore) DependencySummary(ctx context.Context, query DependencyQuery) (DependencySummary, error) {
	query, err := NormalizeDependencyQuery(query)
	if err != nil {
		return DependencySummary{}, err
	}
	summary := DependencySummary{BySeverity: NewSeverityCounts()}
	ecosystems := map[string]int{}
	for _, dep := range s.matchingDependencies(ctx, query) {
		summary.DependencyCount++
		if dep.Ecosystem != "" {
			ecosystems[dep.Ecosystem]++
		}
		if dep.KnownExploited {
			summary.KnownExploitedCount++
		}
		if dep.MaxSeverity != "" {
			summary.VulnerableCount++
			summary.BySeverity[dep.MaxSeverity]++
		}
	}
	summary.ByEcosystem = SortedEcosystemCounts(ecosystems)
	return summary, nil
}

// NewSeverityCounts is the BySeverity map of a summary with nothing counted.
func NewSeverityCounts() map[string]int {
	return map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
}

// SortedEcosystemCounts orders ecosystems by count, then name.
func SortedEcosystemCounts(counts map[string]int) []DependencyEcosystemCount {
	sorted := make([]DependencyEcosystemCount, 0, len(counts))
	for ecosystem, count := range counts {
		sorted = append(sorted, DependencyEcosystemCount{Ecosystem: ecosystem, Count: count})
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Count != sorted[j].Count {
			return sorted[i].Count > sorted[j].Count
		}
		return sorted[i].Ecosystem < sorted[j].Ecosystem
	})
	return sorted
}

func baselineSeverityRank(severity string) int {
	return slices.Index(baselineSeverities, severity)
}

func baselineStatusRank(status string) int {
	return slices.Index(baselineStatuses, status)
}

func (s *MemoryStore) ListBaselineFindings(ctx context.Context, query BaselineFindingQuery) (BaselineFindingPage, error) {
	query, err := NormalizeBaselineFindingQuery(query)
	if err != nil {
		return BaselineFindingPage{}, err
	}
	scope := tenancy.FromContext(ctx)
	needle := strings.ToLower(query.Q)
	s.mu.RLock()
	matching := make([]BaselineFinding, 0, len(s.baselineFindings))
	for _, finding := range s.baselineFindings {
		switch {
		case !s.liveApplicationLocked(finding.ApplicationID),
			!scope.Matches(finding.ApplicationID, query.ApplicationID),
			query.EnvironmentID != "" && finding.EnvironmentID != query.EnvironmentID,
			query.Severity != "" && finding.Severity != query.Severity,
			query.Status != "" && finding.Status != query.Status,
			needle != "" && !strings.Contains(strings.ToLower(finding.Title), needle) &&
				!strings.Contains(strings.ToLower(finding.CheckID), needle) &&
				!strings.Contains(strings.ToLower(finding.Resource), needle):
			continue
		}
		matching = append(matching, s.enrichBaselineFinding(finding))
	}
	s.mu.RUnlock()
	slices.SortFunc(matching, func(a, b BaselineFinding) int {
		for _, order := range [][2]int{{baselineSeverityRank(a.Severity), baselineSeverityRank(b.Severity)}, {baselineStatusRank(a.Status), baselineStatusRank(b.Status)}} {
			if order[0] != order[1] {
				return order[0] - order[1]
			}
		}
		for _, order := range [][2]string{{a.CheckID, b.CheckID}, {a.Resource, b.Resource}, {a.AgentID, b.AgentID}} {
			if byText := strings.Compare(order[0], order[1]); byText != 0 {
				return byText
			}
		}
		return 0
	})
	page := BaselineFindingPage{Total: len(matching), Items: []BaselineFinding{}}
	if query.Offset < len(matching) {
		page.Items = matching[query.Offset:min(query.Offset+query.Limit, len(matching))]
	}
	return page, nil
}
