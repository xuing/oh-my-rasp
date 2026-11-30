package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) GetApiV1EventsAttack(ctx context.Context, request generated.GetApiV1EventsAttackRequestObject) (generated.GetApiV1EventsAttackResponseObject, error) {
	// TODO(tenant-isolation): constrain events to the caller's authorized
	// applications; application_id is a caller-supplied filter, not an enforced
	// boundary. Tracked as finding no-application-tenant-isolation (deferred).
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams("attack", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1EventsAttack200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) GetApiV1EventsHook(ctx context.Context, request generated.GetApiV1EventsHookRequestObject) (generated.GetApiV1EventsHookResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams("hook", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1EventsHook200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) GetApiV1EventsPerformance(ctx context.Context, request generated.GetApiV1EventsPerformanceRequestObject) (generated.GetApiV1EventsPerformanceResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams("performance", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1EventsPerformance200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) GetApiV1EventsCrash(ctx context.Context, request generated.GetApiV1EventsCrashRequestObject) (generated.GetApiV1EventsCrashResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams("crash", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1EventsCrash200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) GetApiV1EventsError(ctx context.Context, request generated.GetApiV1EventsErrorRequestObject) (generated.GetApiV1EventsErrorResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlSecurityEventQueryFromParams("error", eventQueryParameterSet(request.Params)))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1EventsError200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) GetApiV1EventsRecycleBin(ctx context.Context, request generated.GetApiV1EventsRecycleBinRequestObject) (generated.GetApiV1EventsRecycleBinResponseObject, error) {
	events, err := s.server.store.ListEvents(ctx, controlRecycleBinEventQueryFromParams(request.Params))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1EventsRecycleBin200JSONResponse{
		Items: openAPISecurityEvents(events),
	}, nil
}

func (s *strictServer) PostApiV1EventsRecycleBinDelete(ctx context.Context, request generated.PostApiV1EventsRecycleBinDeleteRequestObject) (generated.PostApiV1EventsRecycleBinDeleteResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.SoftDeleteEvents(ctx, userFromContext(ctx).ID, controlEventRecycleBinRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1EventsRecycleBinDelete200JSONResponse(openAPIEventRecycleBinReport(report)), nil
}

func (s *strictServer) PostApiV1EventsRecycleBinRestore(ctx context.Context, request generated.PostApiV1EventsRecycleBinRestoreRequestObject) (generated.PostApiV1EventsRecycleBinRestoreResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.RestoreDeletedEvents(ctx, userFromContext(ctx).ID, controlEventRecycleBinRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1EventsRecycleBinRestore200JSONResponse(openAPIEventRecycleBinReport(report)), nil
}

func (s *strictServer) PostApiV1EventsRecycleBinPurge(ctx context.Context, request generated.PostApiV1EventsRecycleBinPurgeRequestObject) (generated.PostApiV1EventsRecycleBinPurgeResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	report, err := s.server.store.PurgeDeletedEvents(ctx, userFromContext(ctx).ID, controlEventRecycleBinRequestFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1EventsRecycleBinPurge200JSONResponse(openAPIEventRecycleBinReport(report)), nil
}

func (s *strictServer) PostApiV1EventsAttack(ctx context.Context, request generated.PostApiV1EventsAttackRequestObject) (generated.PostApiV1EventsAttackResponseObject, error) {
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
	return generated.PostApiV1EventsAttack202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) PostApiV1EventsHook(ctx context.Context, request generated.PostApiV1EventsHookRequestObject) (generated.PostApiV1EventsHookResponseObject, error) {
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
	return generated.PostApiV1EventsHook202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) PostApiV1EventsPerformance(ctx context.Context, request generated.PostApiV1EventsPerformanceRequestObject) (generated.PostApiV1EventsPerformanceResponseObject, error) {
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
	return generated.PostApiV1EventsPerformance202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) PostApiV1EventsCrash(ctx context.Context, request generated.PostApiV1EventsCrashRequestObject) (generated.PostApiV1EventsCrashResponseObject, error) {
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
	return generated.PostApiV1EventsCrash202JSONResponse(openAPISecurityEvent(event)), nil
}

func (s *strictServer) PostApiV1EventsError(ctx context.Context, request generated.PostApiV1EventsErrorRequestObject) (generated.PostApiV1EventsErrorResponseObject, error) {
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
	return generated.PostApiV1EventsError202JSONResponse(openAPISecurityEvent(event)), nil
}

func controlSecurityEventQueryFromParams(eventType string, params eventQueryParameterSet) control.SecurityEventQuery {
	query := control.SecurityEventQuery{Type: eventType}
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

func controlRecycleBinEventQueryFromParams(params generated.GetApiV1EventsRecycleBinParams) control.SecurityEventQuery {
	query := control.SecurityEventQuery{DeletedOnly: true}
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
