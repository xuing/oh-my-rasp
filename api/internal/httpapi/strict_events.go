package httpapi

import (
	"cmp"
	"context"
	"slices"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListEvents(ctx context.Context, request generated.ListEventsRequestObject) (generated.ListEventsResponseObject, error) {
	filter, err := eventFilter(request.Params)
	if err != nil {
		return nil, err
	}
	limit, err := control.EventPageSize(request.Params.Limit)
	if err != nil {
		return nil, err
	}
	var after *control.EventCursor
	if cursor := stringFromPointer(request.Params.Cursor); cursor != "" {
		position, err := control.DecodeEventCursor(cursor, filter)
		if err != nil {
			return nil, err
		}
		after = &position
	}
	page, err := s.server.store.ListEvents(ctx, filter, after, limit)
	if err != nil {
		return nil, err
	}
	response := generated.ListEvents200JSONResponse{Items: make([]generated.SecurityEvent, 0, len(page.Items))}
	for _, event := range page.Items {
		response.Items = append(response.Items, openAPISecurityEvent(event))
	}
	if page.Next != nil {
		next := page.Next.Encode(filter)
		response.NextCursor = &next
	}
	return response, nil
}

func (s *strictServer) GetEventFacets(ctx context.Context, request generated.GetEventFacetsRequestObject) (generated.GetEventFacetsResponseObject, error) {
	p := request.Params
	filter, err := eventFilter(generated.ListEventsParams{
		ApplicationId: p.ApplicationId, EnvironmentId: p.EnvironmentId, Type: p.Type, Severity: p.Severity, Action: p.Action,
		Hook: p.Hook, Algorithm: p.Algorithm, AgentId: p.AgentId, PolicyId: p.PolicyId, RemoteAddr: p.RemoteAddr, Q: p.Q, From: p.From, To: p.To, Deleted: p.Deleted,
	})
	if err != nil {
		return nil, err
	}
	facets, err := s.server.store.EventFacets(ctx, filter)
	if err != nil {
		return nil, err
	}
	return generated.GetEventFacets200JSONResponse{
		Total:      facets.Total,
		ByType:     keyCounts(facets.Types),
		BySeverity: keyCounts(facets.Severities),
		ByAction:   keyCounts(facets.Actions),
		ByHook:     keyCounts(facets.Hooks),
	}, nil
}

func (s *strictServer) GetEvent(ctx context.Context, request generated.GetEventRequestObject) (generated.GetEventResponseObject, error) {
	event, err := s.server.store.GetEvent(ctx, request.EventID)
	if err != nil {
		return nil, err
	}
	return generated.GetEvent200JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) ExportEventCase(ctx context.Context, request generated.ExportEventCaseRequestObject) (generated.ExportEventCaseResponseObject, error) {
	if request.Body == nil {
		return nil, control.InvalidField("", control.FieldRequired, "is required")
	}
	event, err := s.server.store.GetEvent(ctx, request.EventID)
	if err != nil {
		return nil, err
	}
	exported, err := buildEventCaseExport(event, *request.Body)
	if err != nil {
		return nil, err
	}
	return generated.ExportEventCase200JSONResponse(exported), nil
}

func (s *strictServer) DeleteEvents(ctx context.Context, request generated.DeleteEventsRequestObject) (generated.DeleteEventsResponseObject, error) {
	changed, err := s.changeEvents(ctx, request.Body, s.server.store.DeleteEvents)
	if err != nil {
		return nil, err
	}
	return generated.DeleteEvents200JSONResponse(changed), nil
}

func (s *strictServer) RestoreEvents(ctx context.Context, request generated.RestoreEventsRequestObject) (generated.RestoreEventsResponseObject, error) {
	changed, err := s.changeEvents(ctx, request.Body, s.server.store.RestoreEvents)
	if err != nil {
		return nil, err
	}
	return generated.RestoreEvents200JSONResponse(changed), nil
}

func (s *strictServer) PurgeEvents(ctx context.Context, request generated.PurgeEventsRequestObject) (generated.PurgeEventsResponseObject, error) {
	changed, err := s.changeEvents(ctx, request.Body, s.server.store.PurgeEvents)
	if err != nil {
		return nil, err
	}
	return generated.PurgeEvents200JSONResponse(changed), nil
}

// changeEvents validates a batch and reports the ids change changed. The
// registry has already refused the whole batch if any id is outside the
// caller's applications.
func (s *strictServer) changeEvents(ctx context.Context, body *generated.IdList, change func(context.Context, []string) ([]string, error)) (generated.IdListReport, error) {
	if body == nil {
		return generated.IdListReport{}, control.InvalidField("", control.FieldRequired, "is required")
	}
	if err := control.ValidateEventIDs(body.Ids); err != nil {
		return generated.IdListReport{}, err
	}
	changed, err := change(ctx, body.Ids)
	if err != nil {
		return generated.IdListReport{}, err
	}
	return generated.IdListReport{Ids: changed}, nil
}

// eventFilter reads the filter listEvents and getEventFacets share.
func eventFilter(p generated.ListEventsParams) (control.EventFilter, error) {
	from, err := control.EventBoundOf(timeFromPointer(p.From), "/from", false)
	if err != nil {
		return control.EventFilter{}, err
	}
	to, err := control.EventBoundOf(timeFromPointer(p.To), "/to", true)
	if err != nil {
		return control.EventFilter{}, err
	}
	return control.EventFilter{
		ApplicationID: stringFromPointer(p.ApplicationId),
		EnvironmentID: stringFromPointer(p.EnvironmentId),
		AgentID:       stringFromPointer(p.AgentId),
		PolicyID:      stringFromPointer(p.PolicyId),
		Types:         enumStrings(p.Type),
		Severities:    enumStrings(p.Severity),
		Actions:       enumStrings(p.Action),
		Hook:          stringFromPointer(p.Hook),
		Algorithm:     stringFromPointer(p.Algorithm),
		RemoteAddr:    stringFromPointer(p.RemoteAddr),
		Search:        stringFromPointer(p.Q),
		From:          from,
		To:            to,
		Deleted:       p.Deleted != nil && *p.Deleted,
	}.Normalize()
}

func enumStrings[T ~string](values *[]T) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(*values))
	for i, value := range *values {
		out[i] = string(value)
	}
	return out
}

// keyCounts lists counts largest first, ties by key.
func keyCounts(counts map[string]int) []generated.KeyCount {
	out := make([]generated.KeyCount, 0, len(counts))
	for key, count := range counts {
		out = append(out, generated.KeyCount{Key: key, Count: count})
	}
	slices.SortFunc(out, func(a, b generated.KeyCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key))
	})
	return out
}

// reportedAttributes are an event's attributes as the console and exports
// show them. reported_severity is the store's to say: whatever a producer put
// under that name is not what the agent reported, and the stored one is shown
// when it differs from the severity it reads as.
func reportedAttributes(event control.SecurityEvent) map[string]any {
	attributes := copyStringAnyMap(event.Attributes)
	delete(attributes, "reported_severity")
	if event.ReportedSeverity != "" && event.ReportedSeverity != event.Severity {
		attributes["reported_severity"] = event.ReportedSeverity
	}
	return attributes
}

// openAPISecurityEvent is an event as the console reads it: severity and
// action in the contract's words, typed fields derived from the attributes
// the agent reported, and the reported severity kept when it differs.
func openAPISecurityEvent(event control.SecurityEvent) generated.SecurityEvent {
	action := generated.EventAction(control.EventAction(event.Attributes))
	out := generated.SecurityEvent{
		Id:            event.ID,
		Type:          generated.EventType(event.Type),
		ApplicationId: event.ApplicationID,
		EnvironmentId: event.EnvironmentID,
		AgentId:       event.AgentID,
		Hook:          presentString(event.Hook),
		Algorithm:     presentString(event.Algorithm),
		Severity:      generated.EventSeverity(event.Severity),
		Action:        &action,
		Message:       event.Message,
		OccurredAt:    event.OccurredAt.Time(),
		DeletedAt:     event.DeletedAt,
	}
	if event.PolicyID != "" {
		out.Policy = openAPIPolicyRef(&control.PolicyRef{PolicyID: event.PolicyID, PolicyName: event.PolicyName, Version: event.PolicyVersion})
	}
	if attributes := reportedAttributes(event); len(attributes) > 0 {
		out.Attributes = &attributes
	}
	if confidence, ok := control.EventConfidence(event.Attributes); ok {
		out.Confidence = &confidence
	}
	if latency := control.EventMeasuresOf(event.Attributes).LatencyMicros; latency != nil {
		micros := int(*latency)
		out.LatencyUs = &micros
	}
	if request := control.EventRequestOf(event.Attributes); request != (control.EventRequest{}) {
		out.Request = &generated.EventRequest{Method: presentString(request.Method), Uri: presentString(request.URI), Query: presentString(request.Query), RemoteAddr: presentString(request.RemoteAddr)}
	}
	if event.Agent != nil {
		out.Agent = &generated.EventAgentRef{Id: event.Agent.ID, Hostname: presentString(event.Agent.Hostname), DisplayName: event.Agent.DisplayName()}
	}
	if event.DeletedBy != nil {
		deleter := openAPIActor(*event.DeletedBy)
		out.DeletedBy = &deleter
	}
	return out
}

// presentString is value, or nil when it is empty so the member is omitted.
func presentString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
