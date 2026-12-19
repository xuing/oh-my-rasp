package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *strictServer) GetOverviewAnalytics(ctx context.Context, request generated.GetOverviewAnalyticsRequestObject) (generated.GetOverviewAnalyticsResponseObject, error) {
	params := request.Params
	var bucket control.TimeBucket
	if params.Bucket != nil {
		bucket = control.TimeBucket(*params.Bucket)
	}
	window, err := control.ResolveOverviewWindow(params.From, params.To, bucket, s.server.clock())
	if err != nil {
		return nil, err
	}
	query := control.OverviewQuery{
		Scope:         tenancy.FromContext(ctx),
		ApplicationID: stringFromPointer(params.ApplicationId),
		EnvironmentID: stringFromPointer(params.EnvironmentId),
		Window:        window,
	}
	overview, err := s.server.store.Overview(ctx, query)
	if err != nil {
		return nil, err
	}
	fleet, err := s.fleetHealth(ctx, query)
	if err != nil {
		return nil, err
	}
	return generated.GetOverviewAnalytics200JSONResponse(openAPIOverview(overview, fleet)), nil
}

// fleetHealth counts the agents of the query's scope against the system's
// minimum agent version.
func (s *strictServer) fleetHealth(ctx context.Context, query control.OverviewQuery) (control.FleetHealth, error) {
	agents, err := s.server.store.ListAgents(ctx, control.AgentQuery{Scope: query.Scope, ApplicationID: query.ApplicationID, EnvironmentID: query.EnvironmentID})
	if err != nil {
		return control.FleetHealth{}, err
	}
	settings, err := s.server.store.ListSystemSettings(ctx)
	if err != nil {
		return control.FleetHealth{}, err
	}
	var minimum string
	for _, setting := range settings {
		if setting.Key == "agent.minimum_version" {
			minimum, _ = setting.Value["version"].(string)
		}
	}
	return control.SummarizeFleet(agents, minimum), nil
}

func openAPIOverview(overview control.Overview, fleet control.FleetHealth) generated.Overview {
	bucket := generated.TimeBucket(overview.Window.Bucket)
	trend := make([]generated.AttackTrendPoint, len(overview.AttackTrend))
	for i, point := range overview.AttackTrend {
		trend[i] = generated.AttackTrendPoint{BucketStart: point.BucketStart, Total: point.Total, Blocked: point.Blocked, Logged: point.Logged}
	}
	severity := overview.AttacksBySeverity
	return generated.Overview{
		Window:             generated.Window{From: overview.Window.From, To: overview.Window.To, Bucket: &bucket},
		Attacks:            openAPIAttackCounts(overview.Attacks),
		PreviousAttacks:    openAPIAttackCounts(overview.PreviousAttacks),
		AttackTrend:        trend,
		AttacksBySeverity:  generated.SeverityCounts{Critical: severity.Critical, High: severity.High, Medium: severity.Medium, Low: severity.Low, Info: severity.Info, Unknown: severity.Unknown},
		AttacksByHook:      openAPIKeyCounts(overview.AttacksByHook),
		AttacksByAlgorithm: openAPIKeyCounts(overview.AttacksByAlgorithm),
		Errors:             overview.Errors,
		Fleet:              generated.FleetHealth{Total: fleet.Total, Online: fleet.Online, Offline: fleet.Offline, Outdated: fleet.Outdated, Drift: fleet.Drift},
	}
}

func openAPIAttackCounts(counts control.AttackCounts) generated.AttackCounts {
	return generated.AttackCounts{Total: counts.Total, Blocked: counts.Blocked, Logged: counts.Logged, Unknown: counts.Unknown}
}

func openAPIKeyCounts(counts []control.KeyCount) []generated.KeyCount {
	items := make([]generated.KeyCount, len(counts))
	for i, count := range counts {
		items[i] = generated.KeyCount{Key: count.Key, Count: count.Count}
	}
	return items
}

func (s *strictServer) GetObservabilityAnalytics(ctx context.Context, request generated.GetObservabilityAnalyticsRequestObject) (generated.GetObservabilityAnalyticsResponseObject, error) {
	params := request.Params
	window, err := control.ResolveObservabilityWindow(params.From, params.To, s.server.clock())
	if err != nil {
		return nil, err
	}
	report, err := s.server.store.Observability(ctx, control.ObservabilityQuery{
		Scope:         tenancy.FromContext(ctx),
		ApplicationID: stringFromPointer(params.ApplicationId),
		EnvironmentID: stringFromPointer(params.EnvironmentId),
		From:          window.From,
		To:            window.To,
	})
	if err != nil {
		return nil, err
	}
	return generated.GetObservabilityAnalytics200JSONResponse(openAPIObservability(window, report)), nil
}

func openAPIObservability(window control.AnalyticsWindow, report control.ObservabilityReport) generated.ObservabilityReport {
	var out generated.ObservabilityReport
	out.Window = generated.Window{From: window.From, To: window.To}
	out.RuleOverhead.Available = report.RuleOverhead.Available
	out.RuleOverhead.Items = make([]generated.RuleOverhead, len(report.RuleOverhead.Items))
	for i, item := range report.RuleOverhead.Items {
		converted := generated.RuleOverhead{
			Hook: item.Hook, Algorithm: item.Algorithm, Executions: item.Executions, Blocked: item.Blocked,
			AverageLatencyUs: float32(item.AverageLatencyUS), MaxLatencyUs: item.MaxLatencyUS,
		}
		if item.PolicyID != "" {
			converted.PolicyId = &item.PolicyID
			converted.PolicyVersion = &item.PolicyVersion
			if item.PolicyName != "" {
				converted.PolicyName = &item.PolicyName
			}
		}
		out.RuleOverhead.Items[i] = converted
	}
	out.DetectionLatency.Available = report.DetectionLatency.Available
	out.DetectionLatency.Items = make([]generated.HookLatency, len(report.DetectionLatency.Items))
	for i, item := range report.DetectionLatency.Items {
		out.DetectionLatency.Items[i] = generated.HookLatency{
			Hook: item.Hook, Samples: item.Samples, AverageLatencyUs: float32(item.AverageLatencyUS),
			P50LatencyUs: item.P50LatencyUS, P95LatencyUs: item.P95LatencyUS, MaxLatencyUs: item.MaxLatencyUS,
		}
	}
	out.AgentOverhead.Available = report.AgentOverhead.Available
	out.AgentOverhead.Items = make([]generated.AgentOverhead, len(report.AgentOverhead.Items))
	for i, item := range report.AgentOverhead.Items {
		out.AgentOverhead.Items[i] = generated.AgentOverhead{
			AgentId: item.AgentID, Samples: item.Samples, CpuOverheadPct: float32(item.CPUOverheadPCT),
			MemoryOverheadBytes: item.MemoryOverheadBytes, HookLatencyP95Us: item.HookLatencyP95US, RuleEvalP95Us: item.RuleEvalP95US,
		}
	}
	out.PolicyPerformance.Available = report.PolicyPerformance.Available
	out.PolicyPerformance.Items = make([]generated.PolicyPerformance, len(report.PolicyPerformance.Items))
	for i, item := range report.PolicyPerformance.Items {
		out.PolicyPerformance.Items[i] = generated.PolicyPerformance{
			PolicyId: item.PolicyID, PolicyVersion: item.PolicyVersion, Samples: item.Samples,
			CpuOverheadPct: float32(item.CPUOverheadPCT), HookLatencyP95Us: item.HookLatencyP95US, RuleEvalP95Us: item.RuleEvalP95US,
		}
	}
	return out
}
