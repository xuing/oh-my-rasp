package httpapi

import (
	"context"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

const (
	maxEventBatchSize      = 200
	maxClientEventIDLength = 128
)

var validBatchEventTypes = map[string]bool{
	"attack":      true,
	"hook":        true,
	"performance": true,
	"crash":       true,
	"error":       true,
}

func (s *strictServer) IngestEventBatch(ctx context.Context, request generated.IngestEventBatchRequestObject) (generated.IngestEventBatchResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	env := request.Body
	appID := strings.TrimSpace(env.ApplicationId)
	envID := strings.TrimSpace(env.EnvironmentId)
	agentID := strings.TrimSpace(env.AgentId)
	if appID == "" || envID == "" || agentID == "" {
		return nil, fmt.Errorf("%w: application_id, environment_id, and agent_id are required", control.ErrInvalid)
	}
	if len(env.Events) == 0 {
		return nil, fmt.Errorf("%w: events batch must contain at least 1 event", control.ErrInvalid)
	}
	if len(env.Events) > maxEventBatchSize {
		return nil, fmt.Errorf("%w: events batch exceeds maximum of %d items", control.ErrInvalid, maxEventBatchSize)
	}
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, appID, envID, agentID); err != nil {
		return nil, err
	}

	valid := make([]control.SecurityEvent, 0, len(env.Events))
	rejected := make([]generated.SecurityEventBatchRejection, 0)
	rejectItem := func(idx int, clientID string, code string, msg string) {
		r := generated.SecurityEventBatchRejection{
			Index:   idx,
			Code:    code,
			Message: msg,
		}
		if clientID != "" {
			idCopy := clientID
			r.ClientEventId = &idCopy
		}
		rejected = append(rejected, r)
	}

	for idx, item := range env.Events {
		clientID := strings.TrimSpace(stringFromPointer(item.ClientEventId))
		if len(clientID) > maxClientEventIDLength {
			rejectItem(idx, clientID[:maxClientEventIDLength], "invalid_client_event_id", "client_event_id exceeds maximum length")
			continue
		}
		eventType := strings.ToLower(strings.TrimSpace(stringFromPointer(item.Type)))
		if !validBatchEventTypes[eventType] {
			rejectItem(idx, clientID, "invalid_type", "event type must be one of attack, hook, performance, crash, error")
			continue
		}
		severity := strings.ToLower(strings.TrimSpace(stringFromPointer(item.Severity)))
		if severity == "" {
			rejectItem(idx, clientID, "missing_severity", "severity is required")
			continue
		}
		message := strings.TrimSpace(stringFromPointer(item.Message))
		if message == "" {
			rejectItem(idx, clientID, "missing_message", "message is required")
			continue
		}
		ev := control.SecurityEvent{
			ID:            clientID,
			Type:          eventType,
			ApplicationID: appID,
			EnvironmentID: envID,
			AgentID:       agentID,
			PolicyID:      strings.TrimSpace(stringFromPointer(item.PolicyId)),
			Hook:          strings.TrimSpace(stringFromPointer(item.Hook)),
			Algorithm:     strings.TrimSpace(stringFromPointer(item.Algorithm)),
			Severity:      severity,
			Message:       message,
			OccurredAt:    timeFromPointer(item.OccurredAt),
		}
		if item.PolicyVersion != nil {
			ev.PolicyVersion = *item.PolicyVersion
		}
		if item.Attributes != nil {
			ev.Attributes = copyStringAnyMap(*item.Attributes)
		}
		valid = append(valid, ev)
	}

	result, err := s.server.store.IngestEventsBatch(ctx, valid)
	if err != nil {
		return nil, err
	}
	return generated.IngestEventBatch202JSONResponse{
		Accepted:     result.Accepted,
		Deduplicated: result.Deduplicated,
		Rejected:     rejected,
	}, nil
}

func (s *strictServer) ListAttackEvents(ctx context.Context, request generated.ListAttackEventsRequestObject) (generated.ListAttackEventsResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams(ctx, "attack", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.ListAttackEvents200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) ListHookEvents(ctx context.Context, request generated.ListHookEventsRequestObject) (generated.ListHookEventsResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams(ctx, "hook", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.ListHookEvents200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) ListPerformanceEvents(ctx context.Context, request generated.ListPerformanceEventsRequestObject) (generated.ListPerformanceEventsResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams(ctx, "performance", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.ListPerformanceEvents200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) ListCrashEvents(ctx context.Context, request generated.ListCrashEventsRequestObject) (generated.ListCrashEventsResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams(ctx, "crash", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.ListCrashEvents200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) ListErrorEvents(ctx context.Context, request generated.ListErrorEventsRequestObject) (generated.ListErrorEventsResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams(ctx, "error", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.ListErrorEvents200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) ExportEventCase(ctx context.Context, request generated.ExportEventCaseRequestObject) (generated.ExportEventCaseResponseObject, error) {
	if request.Body == nil || strings.TrimSpace(request.EventId) == "" {
		return nil, control.ErrInvalid
	}
	events, err := s.server.store.ListEvents(ctx, control.SecurityEventQuery{Scope: entitlementScope(ctx), ID: strings.TrimSpace(request.EventId), IncludeDeleted: true, Limit: 1})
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

func (s *strictServer) ListDeletedEvents(ctx context.Context, request generated.ListDeletedEventsRequestObject) (generated.ListDeletedEventsResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlRecycleBinEventQueryFromParams(ctx, request.Params))
	if err != nil {
		return nil, err
	}
	return generated.ListDeletedEvents200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) DeleteEvents(ctx context.Context, request generated.DeleteEventsRequestObject) (generated.DeleteEventsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.SoftDeleteEvents(ctx, userFromContext(ctx).ID, controlEventRecycleBinRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.DeleteEvents200JSONResponse(openAPIEventRecycleBinReport(report)), nil
}

func (s *strictServer) RestoreEvents(ctx context.Context, request generated.RestoreEventsRequestObject) (generated.RestoreEventsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.RestoreDeletedEvents(ctx, userFromContext(ctx).ID, controlEventRecycleBinRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.RestoreEvents200JSONResponse(openAPIEventRecycleBinReport(report)), nil
}

func (s *strictServer) PurgeEvents(ctx context.Context, request generated.PurgeEventsRequestObject) (generated.PurgeEventsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.PurgeDeletedEvents(ctx, userFromContext(ctx).ID, controlEventRecycleBinRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PurgeEvents200JSONResponse(openAPIEventRecycleBinReport(report)), nil
}

func (s *strictServer) IngestAttackEvent(ctx context.Context, request generated.IngestAttackEventRequestObject) (generated.IngestAttackEventResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlSecurityEventFromOpenAPI(*request.Body, "attack")
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	event, err := s.server.store.IngestEvent(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestAttackEvent202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) IngestHookEvent(ctx context.Context, request generated.IngestHookEventRequestObject) (generated.IngestHookEventResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlSecurityEventFromOpenAPI(*request.Body, "hook")
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	event, err := s.server.store.IngestEvent(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestHookEvent202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) IngestPerformanceEvent(ctx context.Context, request generated.IngestPerformanceEventRequestObject) (generated.IngestPerformanceEventResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlSecurityEventFromOpenAPI(*request.Body, "performance")
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	event, err := s.server.store.IngestEvent(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestPerformanceEvent202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) IngestCrashEvent(ctx context.Context, request generated.IngestCrashEventRequestObject) (generated.IngestCrashEventResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlSecurityEventFromOpenAPI(*request.Body, "crash")
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	event, err := s.server.store.IngestEvent(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestCrashEvent202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) IngestErrorEvent(ctx context.Context, request generated.IngestErrorEventRequestObject) (generated.IngestErrorEventResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlSecurityEventFromOpenAPI(*request.Body, "error")
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	event, err := s.server.store.IngestEvent(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestErrorEvent202JSONResponse(openAPISecurityEvent(event)), nil
}

func controlSecurityEventQueryFromParams(ctx context.Context, eventType string, params eventQueryParameterSet) control.SecurityEventQuery {
	query := control.SecurityEventQuery{Scope: entitlementScope(ctx), Type: eventType}
	if params.ApplicationId != nil {
		query.ApplicationID = *params.ApplicationId
	}
	if params.EnvironmentId != nil {
		query.EnvironmentID = *params.EnvironmentId
	}
	if params.AgentId != nil {
		query.AgentID = *params.AgentId
	}
	if params.PolicyId != nil {
		query.PolicyID = *params.PolicyId
	}
	if params.Severity != nil {
		query.Severity = *params.Severity
	}
	if params.Hook != nil {
		query.Hook = *params.Hook
	}
	if params.OccurredAfter != nil {
		query.OccurredAfter = *params.OccurredAfter
	}
	if params.OccurredBefore != nil {
		query.OccurredBefore = *params.OccurredBefore
	}
	if params.Limit != nil {
		query.Limit = *params.Limit
	}
	return query
}

func controlRecycleBinEventQueryFromParams(ctx context.Context, params generated.ListDeletedEventsParams) control.SecurityEventQuery {
	query := control.SecurityEventQuery{Scope: entitlementScope(ctx), DeletedOnly: true}
	if params.Type != nil {
		query.Type = string(*params.Type)
	}
	if params.ApplicationId != nil {
		query.ApplicationID = *params.ApplicationId
	}
	if params.EnvironmentId != nil {
		query.EnvironmentID = *params.EnvironmentId
	}
	if params.AgentId != nil {
		query.AgentID = *params.AgentId
	}
	if params.PolicyId != nil {
		query.PolicyID = *params.PolicyId
	}
	if params.Severity != nil {
		query.Severity = *params.Severity
	}
	if params.Hook != nil {
		query.Hook = *params.Hook
	}
	if params.OccurredAfter != nil {
		query.OccurredAfter = *params.OccurredAfter
	}
	if params.OccurredBefore != nil {
		query.OccurredBefore = *params.OccurredBefore
	}
	if params.Limit != nil {
		query.Limit = *params.Limit
	}
	return query
}

func controlSecurityEventFromOpenAPI(event generated.SecurityEventInput, eventType string) control.SecurityEvent {
	output := control.SecurityEvent{
		Type:          eventType,
		ApplicationID: event.ApplicationId,
		EnvironmentID: event.EnvironmentId,
		AgentID:       event.AgentId,
		Severity:      event.Severity,
		Message:       event.Message,
	}
	if event.PolicyId != nil {
		output.PolicyID = *event.PolicyId
	}
	if event.PolicyVersion != nil {
		output.PolicyVersion = *event.PolicyVersion
	}
	if event.Hook != nil {
		output.Hook = *event.Hook
	}
	if event.Algorithm != nil {
		output.Algorithm = *event.Algorithm
	}
	if event.OccurredAt != nil {
		output.OccurredAt = *event.OccurredAt
	}
	if event.Attributes != nil {
		output.Attributes = copyStringAnyMap(*event.Attributes)
	}
	return output
}

func openAPISecurityEvents(events []control.SecurityEvent) []generated.SecurityEvent {
	result := make([]generated.SecurityEvent, 0, len(events))
	for _, event := range events {
		result = append(result, openAPISecurityEvent(event))
	}
	return result
}

func openAPISecurityEvent(event control.SecurityEvent) generated.SecurityEvent {
	var policyID *string
	if event.PolicyID != "" {
		policyID = &event.PolicyID
	}
	var policyVersion *int
	if event.PolicyVersion != 0 {
		policyVersion = &event.PolicyVersion
	}
	var hook *string
	if event.Hook != "" {
		hook = &event.Hook
	}
	var algorithm *string
	if event.Algorithm != "" {
		algorithm = &event.Algorithm
	}
	var attributes *map[string]interface{}
	if event.Attributes != nil {
		copied := copyStringAnyMap(event.Attributes)
		attributes = &copied
	}
	var deletedBy *string
	if event.DeletedBy != "" {
		deletedBy = &event.DeletedBy
	}
	return generated.SecurityEvent{
		Id:            event.ID,
		Type:          generated.SecurityEventType(event.Type),
		ApplicationId: event.ApplicationID,
		EnvironmentId: event.EnvironmentID,
		AgentId:       event.AgentID,
		PolicyId:      policyID,
		PolicyVersion: policyVersion,
		Hook:          hook,
		Algorithm:     algorithm,
		Severity:      event.Severity,
		Message:       event.Message,
		OccurredAt:    event.OccurredAt,
		Attributes:    attributes,
		DeletedAt:     event.DeletedAt,
		DeletedBy:     deletedBy,
	}
}

func controlEventRecycleBinRequestFromOpenAPI(input generated.EventRecycleBinAction) control.EventRecycleBinRequest {
	return control.EventRecycleBinRequest{IDs: append([]string(nil), input.Ids...)}
}

func openAPIEventRecycleBinReport(report control.EventRecycleBinReport) generated.EventRecycleBinReport {
	return generated.EventRecycleBinReport{
		Ids:   append([]string(nil), report.IDs...),
		Count: report.Count,
	}
}
