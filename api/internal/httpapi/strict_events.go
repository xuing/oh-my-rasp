package httpapi

import (
	"context"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListEvents(context.Context, generated.ListEventsRequestObject) (generated.ListEventsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetEventFacets(context.Context, generated.GetEventFacetsRequestObject) (generated.GetEventFacetsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetEvent(context.Context, generated.GetEventRequestObject) (generated.GetEventResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ExportEventCase(ctx context.Context, request generated.ExportEventCaseRequestObject) (generated.ExportEventCaseResponseObject, error) {
	if request.Body == nil || strings.TrimSpace(request.EventID) == "" {
		return nil, control.ErrInvalid
	}
	events, err := s.server.store.ListEvents(ctx, control.SecurityEventQuery{Scope: entitlementScope(ctx), ID: strings.TrimSpace(request.EventID), IncludeDeleted: true, Limit: 1})
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, control.ErrNotFound
	}
	exported, err := buildEventCaseExport(events[0], *request.Body)
	if err != nil {
		return nil, err
	}
	return generated.ExportEventCase200JSONResponse(exported), nil
}

func (s *strictServer) DeleteEvents(context.Context, generated.DeleteEventsRequestObject) (generated.DeleteEventsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) RestoreEvents(context.Context, generated.RestoreEventsRequestObject) (generated.RestoreEventsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) PurgeEvents(context.Context, generated.PurgeEventsRequestObject) (generated.PurgeEventsResponseObject, error) {
	return nil, control.ErrNotImplemented
}
