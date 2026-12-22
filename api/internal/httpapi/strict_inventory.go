package httpapi

import (
	"cmp"
	"context"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// dependencyParams are the filters list, summary and export share; the three
// generated parameter structs carry the same members.
type dependencyParams struct {
	application, environment, q, ecosystem *string
	minSeverity                            *generated.VulnerabilitySeverity
	vulnerable, knownExploited             *bool
}

func (p dependencyParams) query() control.DependencyQuery {
	query := control.DependencyQuery{
		ApplicationID:  stringFromPointer(p.application),
		EnvironmentID:  stringFromPointer(p.environment),
		Q:              stringFromPointer(p.q),
		Ecosystem:      stringFromPointer(p.ecosystem),
		Vulnerable:     p.vulnerable,
		KnownExploited: p.knownExploited,
	}
	if p.minSeverity != nil {
		query.MinSeverity = string(*p.minSeverity)
	}
	return query
}

func (s *strictServer) ListDependencies(ctx context.Context, request generated.ListDependenciesRequestObject) (generated.ListDependenciesResponseObject, error) {
	params := request.Params
	query := dependencyParams{params.ApplicationId, params.EnvironmentId, params.Q, params.Ecosystem, params.MinSeverity, params.Vulnerable, params.KnownExploited}.query()
	var err error
	if query.Limit, query.Offset, err = control.InventoryPaging(params.Limit, params.Offset); err != nil {
		return nil, err
	}
	page, err := s.server.store.ListDependencies(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]generated.Dependency, 0, len(page.Items))
	for _, dep := range page.Items {
		items = append(items, openAPIDependency(dep))
	}
	return generated.ListDependencies200JSONResponse{Items: items, Total: page.Total}, nil
}

func (s *strictServer) GetDependencySummary(ctx context.Context, request generated.GetDependencySummaryRequestObject) (generated.GetDependencySummaryResponseObject, error) {
	params := request.Params
	summary, err := s.server.store.DependencySummary(ctx, dependencyParams{params.ApplicationId, params.EnvironmentId, params.Q, params.Ecosystem, params.MinSeverity, params.Vulnerable, params.KnownExploited}.query())
	if err != nil {
		return nil, err
	}
	output := generated.DependencySummary{
		DependencyCount:     summary.DependencyCount,
		VulnerableCount:     summary.VulnerableCount,
		KnownExploitedCount: summary.KnownExploitedCount,
		ByEcosystem:         make([]generated.KeyCount, 0, len(summary.ByEcosystem)),
	}
	output.ByMaxSeverity.Critical = summary.BySeverity["critical"]
	output.ByMaxSeverity.High = summary.BySeverity["high"]
	output.ByMaxSeverity.Medium = summary.BySeverity["medium"]
	output.ByMaxSeverity.Low = summary.BySeverity["low"]
	output.ByMaxSeverity.Unknown = summary.BySeverity["unknown"]
	for _, ecosystem := range summary.ByEcosystem {
		output.ByEcosystem = append(output.ByEcosystem, generated.KeyCount{Key: ecosystem.Ecosystem, Count: ecosystem.Count})
	}
	return generated.GetDependencySummary200JSONResponse(output), nil
}

func (s *strictServer) ExportDependencies(ctx context.Context, request generated.ExportDependenciesRequestObject) (generated.ExportDependenciesResponseObject, error) {
	params := request.Params
	// Invalid filters answer 400 before any byte is streamed.
	query, err := control.NormalizeDependencyQuery(dependencyParams{params.ApplicationId, params.EnvironmentId, params.Q, params.Ecosystem, params.MinSeverity, params.Vulnerable, params.KnownExploited}.query())
	if err != nil {
		return nil, err
	}
	return dependencyExport{ctx: ctx, store: s.server.store, query: query}, nil
}

func (s *strictServer) ListBaselineChecks(ctx context.Context, request generated.ListBaselineChecksRequestObject) (generated.ListBaselineChecksResponseObject, error) {
	query, err := baselineQuery(generated.ListBaselineFindingsParams{
		ApplicationId: request.Params.ApplicationId, EnvironmentId: request.Params.EnvironmentId, Severity: request.Params.Severity,
		Status: request.Params.Status, Q: request.Params.Q, Limit: request.Params.Limit, Offset: request.Params.Offset,
	})
	if err != nil {
		return nil, err
	}
	page, err := s.server.store.ListBaselineChecks(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]generated.BaselineCheck, len(page.Items))
	for i, check := range page.Items {
		items[i] = generated.BaselineCheck{
			CheckId:     check.CheckID,
			Title:       check.Title,
			Category:    check.Category,
			Severity:    generated.BaselineSeverity(check.Severity),
			Remediation: presentString(check.Remediation),
			Failed:      check.Failed,
			Warning:     check.Warning,
			Passed:      check.Passed,
			Suppressed:  check.Suppressed,
			ObservedAt:  check.ObservedAt,
		}
	}
	return generated.ListBaselineChecks200JSONResponse{Items: items, Total: page.Total}, nil
}

// baselineQuery reads the filters and the page listBaselineFindings and
// listBaselineChecks share.
func baselineQuery(p generated.ListBaselineFindingsParams) (control.BaselineFindingQuery, error) {
	query := control.BaselineFindingQuery{
		ApplicationID: stringFromPointer(p.ApplicationId),
		EnvironmentID: stringFromPointer(p.EnvironmentId),
		CheckID:       stringFromPointer(p.CheckId),
		Q:             stringFromPointer(p.Q),
	}
	if p.Severity != nil {
		query.Severity = string(*p.Severity)
	}
	if p.Status != nil {
		query.Status = string(*p.Status)
	}
	var err error
	query.Limit, query.Offset, err = control.InventoryPaging(p.Limit, p.Offset)
	return query, err
}

func (s *strictServer) ListBaselineFindings(ctx context.Context, request generated.ListBaselineFindingsRequestObject) (generated.ListBaselineFindingsResponseObject, error) {
	query, err := baselineQuery(request.Params)
	if err != nil {
		return nil, err
	}
	page, err := s.server.store.ListBaselineFindings(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]generated.BaselineFinding, 0, len(page.Items))
	for _, finding := range page.Items {
		items = append(items, openAPIBaselineFinding(finding))
	}
	return generated.ListBaselineFindings200JSONResponse{Items: items, Total: page.Total}, nil
}

func openAPIDependency(dep control.Dependency) generated.Dependency {
	licenses := append([]string{}, dep.Licenses...)
	output := generated.Dependency{
		Id:              dep.ID,
		ApplicationId:   dep.ApplicationID,
		Name:            dep.Name,
		Version:         dep.Version,
		Ecosystem:       dep.Ecosystem,
		Licenses:        &licenses,
		Vulnerabilities: make([]generated.VulnerabilityView, 0, len(dep.Vulnerabilities)),
		KnownExploited:  dep.KnownExploited,
		ObservedAt:      dep.ObservedAt,
	}
	if dep.EnvironmentID != "" {
		output.EnvironmentId = &dep.EnvironmentID
	}
	if dep.AgentID != "" {
		output.AgentId = &dep.AgentID
	}
	if dep.PackagePath != "" {
		output.PackagePath = &dep.PackagePath
	}
	if dep.MaxSeverity != "" {
		severity := generated.VulnerabilitySeverityView(dep.MaxSeverity)
		output.MaxSeverity = &severity
	}
	for _, vulnerability := range dep.Vulnerabilities {
		view := generated.VulnerabilityView{Id: vulnerability.ID, Severity: vulnerabilitySeverityView(vulnerability.Severity), KnownExploited: vulnerability.KnownExploited}
		if vulnerability.CVSS != 0 {
			cvss := vulnerability.CVSS
			view.Cvss = &cvss
		}
		if vulnerability.FixedVersion != "" {
			fixed := vulnerability.FixedVersion
			view.FixedVersion = &fixed
		}
		output.Vulnerabilities = append(output.Vulnerabilities, view)
	}
	return output
}

// vulnerabilitySeverityView names a stored severity; anything the contract
// does not list is unknown, which readers must tolerate.
func vulnerabilitySeverityView(severity string) generated.VulnerabilitySeverityView {
	if view := generated.VulnerabilitySeverityView(severity); view.Valid() {
		return view
	}
	return generated.VulnerabilitySeverityViewUnknown
}

func openAPIBaselineFinding(finding control.BaselineFinding) generated.BaselineFinding {
	agent := generated.EventAgentRef{Id: finding.AgentID, DisplayName: finding.AgentDisplayName()}
	if finding.AgentHostname != "" {
		agent.Hostname = &finding.AgentHostname
	}
	output := generated.BaselineFinding{
		Id:            finding.ID,
		ApplicationId: finding.ApplicationID,
		EnvironmentId: finding.EnvironmentID,
		AgentId:       finding.AgentID,
		Agent:         &agent,
		CheckId:       finding.CheckID,
		Title:         finding.Title,
		Category:      finding.Category,
		Severity:      generated.BaselineSeverity(finding.Severity),
		Status:        generated.BaselineStatus(finding.Status),
		Resource:      finding.Resource,
		ObservedAt:    finding.ObservedAt,
	}
	if finding.Remediation != "" {
		output.Remediation = &finding.Remediation
	}
	if finding.Attributes != nil {
		attributes := copyStringAnyMap(finding.Attributes)
		output.Attributes = &attributes
	}
	return output
}

var dependencyCSVHeader = []string{
	"application_id", "environment_id", "name", "version", "ecosystem", "package_path", "licenses",
	"vulnerability_id", "severity", "cvss", "known_exploited", "fixed_version", "last_observed_at",
}

// dependencyExport streams every dependency a query selects as CSV, one row
// per vulnerability (one row for a dependency without any). It is its own
// response type so rows reach the client as the store yields them, with no
// row cap and nothing held in memory; the request context travels with it
// because the generated visitor receives only the response writer.
type dependencyExport struct {
	ctx   context.Context
	store control.Store
	query control.DependencyQuery
}

func (e dependencyExport) VisitExportDependenciesResponse(w http.ResponseWriter) error {
	body := newIdleDeadlineWriter(w)
	var out *csv.Writer
	start := func() error {
		header := w.Header()
		header.Set("Content-Type", "text/csv; charset=utf-8")
		header.Set("Content-Disposition", `attachment; filename="dependencies.csv"`)
		w.WriteHeader(http.StatusOK)
		out = csv.NewWriter(body)
		return out.Write(dependencyCSVHeader)
	}
	err := e.store.StreamDependencies(e.ctx, e.query, func(dep control.Dependency) error {
		if out == nil {
			if err := start(); err != nil {
				return err
			}
		}
		for _, row := range dependencyCSVRows(dep) {
			if err := out.Write(row); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if out == nil {
			return err
		}
		// The status line is gone; ending the response early is the only way
		// to tell the client the file is incomplete.
		panic(http.ErrAbortHandler)
	}
	if out == nil {
		if err := start(); err != nil {
			return err
		}
	}
	out.Flush()
	if err := cmp.Or(out.Error(), body.finish()); err != nil {
		panic(http.ErrAbortHandler)
	}
	return nil
}

func dependencyCSVRows(dep control.Dependency) [][]string {
	base := []string{
		csvText(dep.ApplicationID), csvText(dep.EnvironmentID), csvText(dep.Name), csvText(dep.Version), csvText(dep.Ecosystem),
		csvText(dep.PackagePath), csvText(strings.Join(dep.Licenses, "; ")),
	}
	observed := dep.ObservedAt.UTC().Format(time.RFC3339)
	if len(dep.Vulnerabilities) == 0 {
		return [][]string{append(base, "", "", "", "", "", observed)}
	}
	rows := make([][]string, 0, len(dep.Vulnerabilities))
	for _, vulnerability := range dep.Vulnerabilities {
		cvss := ""
		if vulnerability.CVSS != 0 {
			cvss = strconv.FormatFloat(vulnerability.CVSS, 'f', -1, 64)
		}
		row := append(append([]string{}, base...), csvText(vulnerability.ID), string(vulnerabilitySeverityView(vulnerability.Severity)), cvss,
			strconv.FormatBool(vulnerability.KnownExploited), csvText(vulnerability.FixedVersion), observed)
		rows = append(rows, row)
	}
	return rows
}
