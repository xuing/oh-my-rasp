package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListDependencies(context.Context, generated.ListDependenciesRequestObject) (generated.ListDependenciesResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ExportDependencies(context.Context, generated.ExportDependenciesRequestObject) (generated.ExportDependenciesResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetDependencySummary(context.Context, generated.GetDependencySummaryRequestObject) (generated.GetDependencySummaryResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListBaselineFindings(context.Context, generated.ListBaselineFindingsRequestObject) (generated.ListBaselineFindingsResponseObject, error) {
	return nil, control.ErrNotImplemented
}
