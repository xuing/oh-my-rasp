package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetOverviewAnalytics(context.Context, generated.GetOverviewAnalyticsRequestObject) (generated.GetOverviewAnalyticsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetObservabilityAnalytics(context.Context, generated.GetObservabilityAnalyticsRequestObject) (generated.GetObservabilityAnalyticsResponseObject, error) {
	return nil, control.ErrNotImplemented
}
