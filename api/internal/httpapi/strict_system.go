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

// GetReadiness pings the store's dependencies. /healthz stays a cheap
// liveness probe; readiness answers 503 when a dependency is unreachable.
func (s *strictServer) GetReadiness(ctx context.Context, _ generated.GetReadinessRequestObject) (generated.GetReadinessResponseObject, error) {
	if checker, ok := s.server.store.(readinessChecker); ok {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if err := checker.CheckReadiness(ctx); err != nil {
			s.server.logger.Warn("readiness check failed", "error", err)
			return nil, fmt.Errorf("%w: a required dependency is unreachable", control.ErrUnavailable)
		}
	}
	return generated.GetReadiness200JSONResponse{Status: "ready"}, nil
}

// GetMetrics renders the Prometheus exposition for the scope the edge
// authorized, from a short-lived cache so repeated scrapes do not rerun the
// store queries. An unscoped scrape also reads the request body admission,
// the process's own, afresh: a cached reading of it would be stale.
func (s *strictServer) GetMetrics(ctx context.Context, _ generated.GetMetricsRequestObject) (generated.GetMetricsResponseObject, error) {
	var b strings.Builder
	b.WriteString(s.server.metrics.renderCached(ctx, s.server.store, s.server.clock, s.server.metricsCacheTTL))
	if tenancy.FromContext(ctx) == nil {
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

func (s *strictServer) GetSystemSettings(context.Context, generated.GetSystemSettingsRequestObject) (generated.GetSystemSettingsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateSystemSettings(context.Context, generated.UpdateSystemSettingsRequestObject) (generated.UpdateSystemSettingsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CleanupOperationalData(context.Context, generated.CleanupOperationalDataRequestObject) (generated.CleanupOperationalDataResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListAuditLogs(context.Context, generated.ListAuditLogsRequestObject) (generated.ListAuditLogsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ExportAuditLogs(context.Context, generated.ExportAuditLogsRequestObject) (generated.ExportAuditLogsResponseObject, error) {
	return nil, control.ErrNotImplemented
}
