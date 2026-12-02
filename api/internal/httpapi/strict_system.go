package httpapi

import (
	"context"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

const maxRuleOverheadTelemetryBatch = 500

func (s *strictServer) GetHealthz(context.Context, generated.GetHealthzRequestObject) (generated.GetHealthzResponseObject, error) {
	return generated.GetHealthz200JSONResponse{Status: "ok"}, nil
}

func (s *strictServer) GetReadyz(context.Context, generated.GetReadyzRequestObject) (generated.GetReadyzResponseObject, error) {
	return generated.GetReadyz200JSONResponse{Status: "ready"}, nil
}

func (s *strictServer) GetV1Version(context.Context, generated.GetV1VersionRequestObject) (generated.GetV1VersionResponseObject, error) {
	return generated.GetV1Version200JSONResponse(systemVersion()), nil
}

func (s *strictServer) GetApiV1SystemVersion(context.Context, generated.GetApiV1SystemVersionRequestObject) (generated.GetApiV1SystemVersionResponseObject, error) {
	return generated.GetApiV1SystemVersion200JSONResponse(systemVersion()), nil
}

func (s *strictServer) GetApiV1AnalyticsOverview(ctx context.Context, request generated.GetApiV1AnalyticsOverviewRequestObject) (generated.GetApiV1AnalyticsOverviewResponseObject, error) {
	overview, err := s.server.store.Overview(ctx, control.OverviewQuery{Scope: entitlementScope(ctx),
		ApplicationID: stringFromPointer(request.Params.ApplicationId),
		EnvironmentID: stringFromPointer(request.Params.EnvironmentId),
	})
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1AnalyticsOverview200JSONResponse(openAPIOverview(overview)), nil
}

func (s *strictServer) GetApiV1AnalyticsObservability(ctx context.Context, request generated.GetApiV1AnalyticsObservabilityRequestObject) (generated.GetApiV1AnalyticsObservabilityResponseObject, error) {
	query := control.ObservabilityQuery{Scope: entitlementScope(ctx)}
	if request.Params.ApplicationId != nil {
		query.ApplicationID = *request.Params.ApplicationId
	}
	if request.Params.PolicyId != nil {
		query.PolicyID = *request.Params.PolicyId
	}
	report, err := s.server.store.Observability(ctx, query)
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1AnalyticsObservability200JSONResponse(openAPIObservabilityReport(report)), nil
}

func (s *strictServer) PostApiV1TelemetryRuleOverhead(ctx context.Context, request generated.PostApiV1TelemetryRuleOverheadRequestObject) (generated.PostApiV1TelemetryRuleOverheadResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	body := request.Body
	appID := strings.TrimSpace(body.ApplicationId)
	envID := strings.TrimSpace(body.EnvironmentId)
	agentID := strings.TrimSpace(body.AgentId)
	if appID == "" || envID == "" || agentID == "" {
		return nil, fmt.Errorf("%w: application_id, environment_id, and agent_id are required", control.ErrInvalid)
	}
	if len(body.Samples) == 0 || len(body.Samples) > maxRuleOverheadTelemetryBatch {
		return nil, fmt.Errorf("%w: samples must contain between 1 and %d items", control.ErrInvalid, maxRuleOverheadTelemetryBatch)
	}
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, appID, envID, agentID); err != nil {
		return nil, err
	}

	samples := make([]control.RuleOverheadSample, 0, len(body.Samples))
	for _, sample := range body.Samples {
		ruleID := strings.TrimSpace(sample.RuleId)
		hook := strings.TrimSpace(sample.Hook)
		if ruleID == "" || hook == "" || sample.Executions < 0 {
			return nil, fmt.Errorf("%w: rule_id, hook, and non-negative executions are required", control.ErrInvalid)
		}
		out := control.RuleOverheadSample{
			BucketStart:   timeFromPointer(sample.BucketStart),
			ApplicationID: appID,
			EnvironmentID: envID,
			PolicyID:      strings.TrimSpace(stringFromPointer(sample.PolicyId)),
			RuleID:        ruleID,
			Hook:          hook,
			Executions:    uint64(sample.Executions),
		}
		if sample.PolicyVersion != nil && *sample.PolicyVersion > 0 {
			out.PolicyVersion = uint32(*sample.PolicyVersion)
		}
		if sample.Blocked != nil && *sample.Blocked > 0 {
			out.Blocked = uint64(*sample.Blocked)
		}
		if sample.TotalNs != nil && *sample.TotalNs > 0 {
			out.TotalNS = uint64(*sample.TotalNs)
		}
		if sample.MaxNs != nil && *sample.MaxNs > 0 {
			out.MaxNS = uint64(*sample.MaxNs)
		}
		samples = append(samples, out)
	}

	if err := s.server.store.RecordRuleOverhead(ctx, samples); err != nil {
		return nil, err
	}
	return generated.PostApiV1TelemetryRuleOverhead202JSONResponse{Accepted: len(samples)}, nil
}

func (s *strictServer) GetApiV1AuditLogs(ctx context.Context, _ generated.GetApiV1AuditLogsRequestObject) (generated.GetApiV1AuditLogsResponseObject, error) {
	logs, err := s.server.store.ListAuditLogs(ctx)
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1AuditLogs200JSONResponse{
		Items: openAPIAuditLogs(logs),
	}, nil
}

func (s *strictServer) GetApiV1SystemSettings(ctx context.Context, _ generated.GetApiV1SystemSettingsRequestObject) (generated.GetApiV1SystemSettingsResponseObject, error) {
	settings, err := s.server.store.ListSystemSettings(ctx)
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1SystemSettings200JSONResponse{Items: openAPISystemSettings(settings)}, nil
}

func (s *strictServer) GetApiV1SystemEdition(context.Context, generated.GetApiV1SystemEditionRequestObject) (generated.GetApiV1SystemEditionResponseObject, error) {
	return generated.GetApiV1SystemEdition200JSONResponse(openAPIEditionStatus()), nil
}

func (s *strictServer) PutApiV1SystemSettingsKey(ctx context.Context, request generated.PutApiV1SystemSettingsKeyRequestObject) (generated.PutApiV1SystemSettingsKeyResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	setting, err := s.server.store.UpsertSystemSetting(ctx, userFromContext(ctx).ID, control.SystemSetting{
		Key:   request.Key,
		Value: copyStringAnyMap(request.Body.Value),
	})
	if err != nil {
		return nil, err
	}
	return generated.PutApiV1SystemSettingsKey200JSONResponse(openAPISystemSetting(setting)), nil
}

func (s *strictServer) PostApiV1MaintenanceCleanup(ctx context.Context, request generated.PostApiV1MaintenanceCleanupRequestObject) (generated.PostApiV1MaintenanceCleanupResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.MaintenanceCleanup(ctx, userFromContext(ctx).ID, controlMaintenanceCleanupRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1MaintenanceCleanup200JSONResponse(openAPIMaintenanceCleanupReport(report)), nil
}

func openAPIObservabilityReport(report control.ObservabilityReport) generated.ObservabilityReport {
	return generated.ObservabilityReport{
		RuleOverhead:      openAPIRuleOverhead(report.RuleOverhead),
		HookLatency:       openAPIHookLatency(report.HookLatency),
		AgentOverhead:     openAPIAgentOverhead(report.AgentOverhead),
		PolicyPerformance: openAPIPolicyPerformance(report.PolicyPerformance),
	}
}

func openAPIRuleOverhead(samples []control.RuleOverhead) []generated.RuleOverhead {
	result := make([]generated.RuleOverhead, 0, len(samples))
	for _, sample := range samples {
		result = append(result, generated.RuleOverhead{
			PolicyId:         sample.PolicyID,
			PolicyVersion:    sample.PolicyVersion,
			RuleId:           sample.RuleID,
			Hook:             sample.Hook,
			Executions:       sample.Executions,
			Blocked:          sample.Blocked,
			AverageLatencyUs: float32(sample.AverageLatencyUS),
			P95LatencyUs:     sample.P95LatencyUS,
			MaxLatencyUs:     sample.MaxLatencyUS,
		})
	}
	return result
}

func openAPIHookLatency(samples []control.HookLatency) []generated.HookLatency {
	result := make([]generated.HookLatency, 0, len(samples))
	for _, sample := range samples {
		result = append(result, generated.HookLatency{
			Hook:             sample.Hook,
			Calls:            sample.Calls,
			AverageLatencyUs: float32(sample.AverageLatencyUS),
			P50LatencyUs:     sample.P50LatencyUS,
			P95LatencyUs:     sample.P95LatencyUS,
			MaxLatencyUs:     sample.MaxLatencyUS,
		})
	}
	return result
}

func openAPIAgentOverhead(samples []control.AgentOverhead) []generated.AgentOverhead {
	result := make([]generated.AgentOverhead, 0, len(samples))
	for _, sample := range samples {
		result = append(result, generated.AgentOverhead{
			AgentId:             sample.AgentID,
			Samples:             sample.Samples,
			CpuOverheadPct:      float32(sample.CPUOverheadPCT),
			MemoryOverheadBytes: sample.MemoryOverheadBytes,
			HookLatencyP95Us:    sample.HookLatencyP95US,
			RuleEvalP95Us:       sample.RuleEvalP95US,
		})
	}
	return result
}

func openAPIPolicyPerformance(samples []control.PolicyPerformance) []generated.PolicyPerformance {
	result := make([]generated.PolicyPerformance, 0, len(samples))
	for _, sample := range samples {
		result = append(result, generated.PolicyPerformance{
			PolicyId:         sample.PolicyID,
			PolicyVersion:    sample.PolicyVersion,
			Samples:          sample.Samples,
			CpuOverheadPct:   float32(sample.CPUOverheadPCT),
			HookLatencyP95Us: sample.HookLatencyP95US,
			RuleEvalP95Us:    sample.RuleEvalP95US,
		})
	}
	return result
}

func openAPIOverview(overview control.Overview) generated.Overview {
	return generated.Overview{
		ApplicationCount:   overview.ApplicationCount,
		AgentCount:         overview.AgentCount,
		OnlineAgents:       overview.OnlineAgents,
		EventCount:         overview.EventCount,
		EventsByType:       copyStringIntMap(overview.EventsByType),
		EventsBySeverity:   copyStringIntMap(overview.EventsBySeverity),
		AttackTrend:        openAPITrendPoints(overview.AttackTrend),
		AttacksByHook:      copyStringIntMap(overview.AttacksByHook),
		AttacksByAlgorithm: copyStringIntMap(overview.AttacksByAlgorithm),
		AttacksByUserAgent: copyStringIntMap(overview.AttacksByUserAgent),
		CrashCount:         overview.CrashCount,
	}
}

func openAPITrendPoints(points []control.TrendPoint) []generated.TrendPoint {
	result := make([]generated.TrendPoint, 0, len(points))
	for _, point := range points {
		result = append(result, generated.TrendPoint{
			BucketStart: point.BucketStart,
			Count:       point.Count,
		})
	}
	return result
}

func openAPIAuditLogs(logs []control.AuditLog) []generated.AuditLog {
	result := make([]generated.AuditLog, 0, len(logs))
	for _, log := range logs {
		result = append(result, openAPIAuditLog(log))
	}
	return result
}

func openAPIAuditLog(log control.AuditLog) generated.AuditLog {
	var details *map[string]interface{}
	if log.Details != nil {
		copied := copyStringAnyMap(log.Details)
		details = &copied
	}
	return generated.AuditLog{
		Id:        log.ID,
		ActorId:   log.ActorID,
		Action:    log.Action,
		Resource:  log.Resource,
		Details:   details,
		CreatedAt: log.CreatedAt,
	}
}

func openAPISystemSettings(settings []control.SystemSetting) []generated.SystemSetting {
	result := make([]generated.SystemSetting, 0, len(settings))
	for _, setting := range settings {
		result = append(result, openAPISystemSetting(setting))
	}
	return result
}

func openAPISystemSetting(setting control.SystemSetting) generated.SystemSetting {
	var updatedBy *string
	if setting.UpdatedBy != "" {
		updatedBy = &setting.UpdatedBy
	}
	return generated.SystemSetting{
		Key:       setting.Key,
		Value:     copyStringAnyMap(setting.Value),
		UpdatedBy: updatedBy,
		UpdatedAt: setting.UpdatedAt,
	}
}

func openAPIEditionStatus() generated.EditionStatus {
	note := "Open-source self-hosted deployments do not require a license key and do not enforce license limits."
	return generated.EditionStatus{
		Edition:            generated.OssSelfHosted,
		DisplayName:        "Open Source Self-Hosted",
		DeploymentModel:    generated.SingleOrganizationSelfHosted,
		LicenseRequired:    false,
		LicenseEnforcement: generated.None,
		LicenseStatus:      generated.NotApplicable,
		Note:               &note,
	}
}

func controlMaintenanceCleanupRequestFromOpenAPI(input generated.MaintenanceCleanupRequest) control.MaintenanceCleanupRequest {
	includeEvents := boolFromPointerDefault(input.IncludeEvents, true)
	includeDependencies := boolFromPointerDefault(input.IncludeDependencies, true)
	includeBaselineFindings := boolFromPointerDefault(input.IncludeBaselineFindings, true)
	includeAlertDeliveries := boolFromPointerDefault(input.IncludeAlertDeliveries, true)
	return control.MaintenanceCleanupRequest{
		ApplicationID:           stringFromPointer(input.ApplicationId),
		Before:                  input.Before,
		DryRun:                  boolFromPointerDefault(input.DryRun, true),
		IncludeEvents:           includeEvents,
		IncludeDependencies:     includeDependencies,
		IncludeBaselineFindings: includeBaselineFindings,
		IncludeAlertDeliveries:  includeAlertDeliveries,
		Confirmation:            stringFromPointer(input.Confirmation),
	}
}

func openAPIMaintenanceCleanupReport(report control.MaintenanceCleanupReport) generated.MaintenanceCleanupReport {
	var applicationID *string
	if report.ApplicationID != "" {
		applicationID = &report.ApplicationID
	}
	return generated.MaintenanceCleanupReport{
		ApplicationId: applicationID,
		Before:        report.Before,
		Counts:        copyStringIntMap(report.Counts),
		DryRun:        report.DryRun,
	}
}
