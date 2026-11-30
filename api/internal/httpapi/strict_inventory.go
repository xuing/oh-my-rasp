package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetApiV1Dependencies(ctx context.Context, request generated.GetApiV1DependenciesRequestObject) (generated.GetApiV1DependenciesResponseObject, error) {
	// TODO(tenant-isolation): limit to the caller's authorized applications rather
	// than trusting the caller-supplied application_id filter. Tracked as finding
	// no-application-tenant-isolation (deferred to a dedicated PR).
	dependencies, err := s.server.store.ListDependencies(ctx, controlDependencyQueryFromParams(dependencyQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1Dependencies200JSONResponse{
		Items: openAPIDependencies(dependencies),
	}, nil
}

func (s *strictServer) GetApiV1DependenciesExport(ctx context.Context, _ generated.GetApiV1DependenciesExportRequestObject) (generated.GetApiV1DependenciesExportResponseObject, error) {
	dependencies, err := s.server.store.ListDependencies(ctx, control.DependencyQuery{Limit: 1000})
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1DependenciesExport200JSONResponse{
		Items: openAPIDependencies(dependencies),
	}, nil
}

func (s *strictServer) GetApiV1DependenciesSummary(ctx context.Context, request generated.GetApiV1DependenciesSummaryRequestObject) (generated.GetApiV1DependenciesSummaryResponseObject, error) {
	summary, err := s.server.store.DependencySummary(ctx, control.DependencyQuery{
		ApplicationID: stringFromPointer(request.Params.ApplicationId),
		AgentID:       stringFromPointer(request.Params.AgentId),
	})
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1DependenciesSummary200JSONResponse(openAPIDependencySummary(summary)), nil
}

func (s *strictServer) PostApiV1Dependencies(ctx context.Context, request generated.PostApiV1DependenciesRequestObject) (generated.PostApiV1DependenciesResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlDependencyFromOpenAPI(*request.Body)
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, "", input.AgentID); err != nil {
		return nil, err
	}
	dependency, err := s.server.store.IngestDependency(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1Dependencies202JSONResponse(openAPIDependency(dependency)), nil
}

func (s *strictServer) GetApiV1BaselineFindings(ctx context.Context, request generated.GetApiV1BaselineFindingsRequestObject) (generated.GetApiV1BaselineFindingsResponseObject, error) {
	findings, err := s.server.store.ListBaselineFindings(ctx, controlBaselineFindingQueryFromParams(baselineFindingQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1BaselineFindings200JSONResponse{
		Items: openAPIBaselineFindings(findings),
	}, nil
}

func (s *strictServer) PostApiV1BaselineFindings(ctx context.Context, request generated.PostApiV1BaselineFindingsRequestObject) (generated.PostApiV1BaselineFindingsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlBaselineFindingFromOpenAPI(*request.Body)
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	finding, err := s.server.store.IngestBaselineFinding(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1BaselineFindings202JSONResponse(openAPIBaselineFinding(finding)), nil
}

func controlDependencyFromOpenAPI(dependency generated.DependencyInput) control.Dependency {
	output := control.Dependency{
		ApplicationID: dependency.ApplicationId,
		Name:          dependency.Name,
	}
	if dependency.AgentId != nil {
		output.AgentID = *dependency.AgentId
	}
	if dependency.Version != nil {
		output.Version = *dependency.Version
	}
	if dependency.Ecosystem != nil {
		output.Ecosystem = *dependency.Ecosystem
	}
	if dependency.PackagePath != nil {
		output.PackagePath = *dependency.PackagePath
	}
	if dependency.Licenses != nil {
		output.Licenses = append([]string(nil), (*dependency.Licenses)...)
	}
	if dependency.Vulnerabilities != nil {
		output.Vulnerabilities = controlDependencyVulnerabilitiesFromOpenAPI(*dependency.Vulnerabilities)
	}
	if dependency.ObservedAt != nil {
		output.ObservedAt = *dependency.ObservedAt
	}
	return output
}

func controlDependencyQueryFromParams(params dependencyQueryParameterSet) control.DependencyQuery {
	query := control.DependencyQuery{}
	if params.ApplicationId != nil {
		query.ApplicationID = *params.ApplicationId
	}
	if params.AgentId != nil {
		query.AgentID = *params.AgentId
	}
	if params.Name != nil {
		query.Name = *params.Name
	}
	if params.Ecosystem != nil {
		query.Ecosystem = *params.Ecosystem
	}
	if params.VulnerabilitySeverity != nil {
		query.VulnerabilitySeverity = string(*params.VulnerabilitySeverity)
	}
	if params.ObservedAfter != nil {
		query.ObservedAfter = *params.ObservedAfter
	}
	if params.ObservedBefore != nil {
		query.ObservedBefore = *params.ObservedBefore
	}
	if params.Limit != nil {
		query.Limit = *params.Limit
	}
	return query
}

func openAPIDependency(dependency control.Dependency) generated.Dependency {
	licenses := append([]string(nil), dependency.Licenses...)
	packagePath := dependency.PackagePath
	vulnerabilities := openAPIDependencyVulnerabilities(dependency.Vulnerabilities)
	output := generated.Dependency{
		Id:            dependency.ID,
		ApplicationId: dependency.ApplicationID,
		AgentId:       dependency.AgentID,
		Name:          dependency.Name,
		Version:       dependency.Version,
		Ecosystem:     dependency.Ecosystem,
		ObservedAt:    dependency.ObservedAt,
	}
	if dependency.PackagePath != "" {
		output.PackagePath = &packagePath
	}
	if dependency.Licenses != nil {
		output.Licenses = &licenses
	}
	if dependency.Vulnerabilities != nil {
		output.Vulnerabilities = &vulnerabilities
	}
	return output
}

func openAPIDependencies(dependencies []control.Dependency) []generated.Dependency {
	result := make([]generated.Dependency, 0, len(dependencies))
	for _, dependency := range dependencies {
		result = append(result, openAPIDependency(dependency))
	}
	return result
}

func openAPIDependencySummary(summary control.DependencySummary) generated.DependencySummary {
	return generated.DependencySummary{
		DependencyCount:           summary.DependencyCount,
		VulnerableDependencyCount: summary.VulnerableDependencyCount,
		KnownExploitedCount:       summary.KnownExploitedCount,
		DependenciesByEcosystem:   copyStringIntMap(summary.DependenciesByEcosystem),
		VulnerabilitiesBySeverity: copyStringIntMap(summary.VulnerabilitiesBySeverity),
	}
}

func controlDependencyVulnerabilitiesFromOpenAPI(vulnerabilities []generated.DependencyVulnerability) []control.DependencyVulnerability {
	result := make([]control.DependencyVulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		output := control.DependencyVulnerability{
			ID:       vulnerability.Id,
			Severity: string(vulnerability.Severity),
		}
		if vulnerability.Cvss != nil {
			output.CVSS = float64(*vulnerability.Cvss)
		}
		if vulnerability.KnownExploited != nil {
			output.KnownExploited = *vulnerability.KnownExploited
		}
		if vulnerability.FixedVersion != nil {
			output.FixedVersion = *vulnerability.FixedVersion
		}
		result = append(result, output)
	}
	return result
}

func openAPIDependencyVulnerabilities(vulnerabilities []control.DependencyVulnerability) []generated.DependencyVulnerability {
	result := make([]generated.DependencyVulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		output := generated.DependencyVulnerability{
			Id:       vulnerability.ID,
			Severity: generated.DependencyVulnerabilitySeverity(vulnerability.Severity),
		}
		if vulnerability.CVSS != 0 {
			cvss := float32(vulnerability.CVSS)
			output.Cvss = &cvss
		}
		if vulnerability.KnownExploited {
			knownExploited := vulnerability.KnownExploited
			output.KnownExploited = &knownExploited
		}
		if vulnerability.FixedVersion != "" {
			fixedVersion := vulnerability.FixedVersion
			output.FixedVersion = &fixedVersion
		}
		result = append(result, output)
	}
	return result
}

func controlBaselineFindingFromOpenAPI(finding generated.BaselineFindingInput) control.BaselineFinding {
	output := control.BaselineFinding{
		ApplicationID: finding.ApplicationId,
		EnvironmentID: finding.EnvironmentId,
		AgentID:       finding.AgentId,
		CheckID:       finding.CheckId,
		Title:         finding.Title,
		Severity:      string(finding.Severity),
		Status:        string(finding.Status),
	}
	if finding.Category != nil {
		output.Category = *finding.Category
	}
	if finding.Resource != nil {
		output.Resource = *finding.Resource
	}
	if finding.Remediation != nil {
		output.Remediation = *finding.Remediation
	}
	if finding.Attributes != nil {
		output.Attributes = copyStringAnyMap(*finding.Attributes)
	}
	if finding.ObservedAt != nil {
		output.ObservedAt = *finding.ObservedAt
	}
	return output
}

func controlBaselineFindingQueryFromParams(params baselineFindingQueryParameterSet) control.BaselineFindingQuery {
	query := control.BaselineFindingQuery{}
	if params.ApplicationId != nil {
		query.ApplicationID = *params.ApplicationId
	}
	if params.EnvironmentId != nil {
		query.EnvironmentID = *params.EnvironmentId
	}
	if params.AgentId != nil {
		query.AgentID = *params.AgentId
	}
	if params.Severity != nil {
		query.Severity = string(*params.Severity)
	}
	if params.Status != nil {
		query.Status = string(*params.Status)
	}
	if params.Category != nil {
		query.Category = *params.Category
	}
	if params.ObservedAfter != nil {
		query.ObservedAfter = *params.ObservedAfter
	}
	if params.ObservedBefore != nil {
		query.ObservedBefore = *params.ObservedBefore
	}
	if params.Limit != nil {
		query.Limit = *params.Limit
	}
	return query
}

func openAPIBaselineFinding(finding control.BaselineFinding) generated.BaselineFinding {
	var remediation *string
	if finding.Remediation != "" {
		remediation = &finding.Remediation
	}
	var attributes *map[string]interface{}
	if finding.Attributes != nil {
		copied := copyStringAnyMap(finding.Attributes)
		attributes = &copied
	}
	return generated.BaselineFinding{
		Id:            finding.ID,
		ApplicationId: finding.ApplicationID,
		EnvironmentId: finding.EnvironmentID,
		AgentId:       finding.AgentID,
		CheckId:       finding.CheckID,
		Title:         finding.Title,
		Category:      finding.Category,
		Severity:      generated.BaselineFindingSeverity(finding.Severity),
		Status:        generated.BaselineFindingStatus(finding.Status),
		Resource:      finding.Resource,
		Remediation:   remediation,
		Attributes:    attributes,
		ObservedAt:    finding.ObservedAt,
	}
}

func openAPIBaselineFindings(findings []control.BaselineFinding) []generated.BaselineFinding {
	result := make([]generated.BaselineFinding, 0, len(findings))
	for _, finding := range findings {
		result = append(result, openAPIBaselineFinding(finding))
	}
	return result
}
