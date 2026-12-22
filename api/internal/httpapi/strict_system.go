package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *strictServer) GetHealth(context.Context, generated.GetHealthRequestObject) (generated.GetHealthResponseObject, error) {
	return generated.GetHealth200JSONResponse{Status: "ok"}, nil
}

type readinessChecker interface {
	CheckReadiness(ctx context.Context) error
}

// GetReadiness asks the store and the rate limiter for their dependencies.
// /healthz stays a cheap liveness probe; readiness answers 503 when a
// dependency is unreachable.
func (s *strictServer) GetReadiness(ctx context.Context, _ generated.GetReadinessRequestObject) (generated.GetReadinessResponseObject, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for _, part := range []any{s.server.store, s.server.rateLimiter} {
		checker, ok := part.(readinessChecker)
		if !ok {
			continue
		}
		if err := checker.CheckReadiness(ctx); err != nil {
			s.server.logger.Warn("readiness check failed", "error", err)
			return nil, fmt.Errorf("%w: a required dependency is unreachable", control.ErrUnavailable)
		}
	}
	return generated.GetReadiness200JSONResponse{Status: "ready"}, nil
}

// GetMetrics renders the Prometheus exposition for the scope the edge
// authorized, from a short-lived cache so repeated scrapes do not rerun the
// store queries. A scrape of every application also reads the request body
// admission, the process's own, afresh: a cached reading of it would be stale.
func (s *strictServer) GetMetrics(ctx context.Context, _ generated.GetMetricsRequestObject) (generated.GetMetricsResponseObject, error) {
	var b strings.Builder
	b.WriteString(s.server.metrics.renderCached(ctx, s.server.store, s.server.clock, s.server.metricsCacheTTL))
	if tenancy.FromContext(ctx).IsAll() {
		s.server.bodies.writeMetrics(&b)
	}
	return prometheusText(b.String()), nil
}

// prometheusText is the Prometheus text exposition, a body the contract
// leaves undeclared.
type prometheusText string

func (body prometheusText) VisitGetMetricsResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte(body))
	return err
}

func (s *strictServer) GetVersion(context.Context, generated.GetVersionRequestObject) (generated.GetVersionResponseObject, error) {
	return generated.GetVersion200JSONResponse(systemVersion()), nil
}

func (s *strictServer) GetSystemVersion(context.Context, generated.GetSystemVersionRequestObject) (generated.GetSystemVersionResponseObject, error) {
	return generated.GetSystemVersion200JSONResponse(systemVersion()), nil
}

// CleanupOperationalData takes the chosen classes' data from before the
// cutoff out of the store, or counts it for a dry run. Analytics follows
// from the cleanup once it commits.
func (s *strictServer) CleanupOperationalData(ctx context.Context, request generated.CleanupOperationalDataRequestObject) (generated.CleanupOperationalDataResponseObject, error) {
	body := request.Body
	cleanup := control.MaintenanceCleanupRequest{Before: body.Before, DryRun: body.DryRun, Confirmation: stringFromPointer(body.Confirmation)}
	switch application := stringFromPointer(body.ApplicationId); {
	case body.Scope == generated.CleanupRequestScopeApplication && application == "":
		return nil, control.InvalidField("/application_id", control.FieldRequired, "is required with scope application")
	case body.Scope == generated.CleanupRequestScopeInstallation && body.ApplicationId != nil:
		return nil, control.InvalidField("/application_id", control.FieldNotAllowed, "is only taken with scope application")
	default:
		cleanup.ApplicationID = application
	}
	for _, class := range body.Classes {
		switch class {
		case generated.Events:
			cleanup.IncludeEvents = true
		case generated.Dependencies:
			cleanup.IncludeDependencies = true
		case generated.BaselineFindings:
			cleanup.IncludeBaselineFindings = true
		case generated.AlertDeliveries:
			cleanup.IncludeAlertDeliveries = true
		}
	}
	report, err := s.server.store.MaintenanceCleanup(ctx, cleanup)
	if err != nil {
		return nil, err
	}
	answer := generated.CleanupReport{
		Before: report.Before,
		DryRun: report.DryRun,
		Counts: generated.CleanupCounts{
			Events:                  report.Counts.Events,
			Dependencies:            report.Counts.Dependencies,
			BaselineFindings:        report.Counts.BaselineFindings,
			AlertDeliveries:         report.Counts.AlertDeliveries,
			CascadedAlertDeliveries: report.Counts.CascadedAlertDeliveries,
		},
	}
	if report.ApplicationID != "" {
		answer.ApplicationId = &report.ApplicationID
	}
	answer.Outcomes.Postgres = generated.CleanupReportOutcomesPostgresDone
	if report.DryRun {
		answer.Outcomes.Postgres = generated.CleanupReportOutcomesPostgresSkipped
	}
	answer.Outcomes.Analytics = generated.CleanupReportOutcomesAnalytics(report.Analytics)
	return generated.CleanupOperationalData200JSONResponse(answer), nil
}
