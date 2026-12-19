package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListAlertRules(ctx context.Context, request generated.ListAlertRulesRequestObject) (generated.ListAlertRulesResponseObject, error) {
	rules, err := s.server.store.ListAlertRules(ctx, control.AlertRuleQuery{Scope: entitlementScope(ctx), ApplicationID: stringFromPointer(request.Params.ApplicationId)})
	if err != nil {
		return nil, err
	}
	return generated.ListAlertRules200JSONResponse{Items: openAPIAlertRules(rules)}, nil
}

func (s *strictServer) CreateAlertRule(ctx context.Context, request generated.CreateAlertRuleRequestObject) (generated.CreateAlertRuleResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	rule, err := s.server.store.CreateAlertRule(ctx, userFromContext(ctx).ID, controlAlertRuleFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.CreateAlertRule201JSONResponse(openAPIAlertRule(rule)), nil
}

func (s *strictServer) UpdateAlertRule(ctx context.Context, request generated.UpdateAlertRuleRequestObject) (generated.UpdateAlertRuleResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	rule, err := s.server.store.UpdateAlertRule(ctx, userFromContext(ctx).ID, request.AlertRuleID, controlAlertRuleFromOpenAPI(*request.Body))
	if err != nil {
		return nil, err
	}
	return generated.UpdateAlertRule200JSONResponse(openAPIAlertRule(rule)), nil
}

func (s *strictServer) ListAlertDeliveries(ctx context.Context, request generated.ListAlertDeliveriesRequestObject) (generated.ListAlertDeliveriesResponseObject, error) {
	deliveries, err := s.server.store.ListAlertDeliveries(ctx, control.AlertDeliveryQuery{Scope: entitlementScope(ctx), ApplicationID: stringFromPointer(request.Params.ApplicationId)})
	if err != nil {
		return nil, err
	}
	return generated.ListAlertDeliveries200JSONResponse{Items: openAPIAlertDeliveries(deliveries)}, nil
}

func openAPIAlertRules(rules []control.AlertRule) []generated.AlertRule {
	result := make([]generated.AlertRule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, openAPIAlertRule(rule))
	}
	return result
}

func openAPIAlertRule(rule control.AlertRule) generated.AlertRule {
	var applicationID *string
	if rule.ApplicationID != "" {
		applicationID = &rule.ApplicationID
	}
	return generated.AlertRule{
		Id:            rule.ID,
		ApplicationId: applicationID,
		Name:          rule.Name,
		Description:   rule.Description,
		Enabled:       rule.Enabled,
		EventType:     generated.AlertRuleEventType(rule.EventType),
		Severity:      generated.AlertRuleSeverity(rule.Severity),
		Condition:     rule.Condition,
		Target:        rule.Target,
		CreatedAt:     rule.CreatedAt,
		UpdatedAt:     rule.UpdatedAt,
	}
}

func controlAlertRuleFromOpenAPI(rule generated.AlertRuleInput) control.AlertRule {
	output := control.AlertRule{
		Name:      rule.Name,
		Enabled:   rule.Enabled,
		EventType: string(rule.EventType),
		Severity:  string(rule.Severity),
		Target:    rule.Target,
	}
	if rule.ApplicationId != nil {
		output.ApplicationID = *rule.ApplicationId
	}
	if rule.Description != nil {
		output.Description = *rule.Description
	}
	if rule.Condition != nil {
		output.Condition = *rule.Condition
	}
	return output
}

func openAPIAlertDeliveries(deliveries []control.AlertDelivery) []generated.AlertDelivery {
	result := make([]generated.AlertDelivery, 0, len(deliveries))
	for _, delivery := range deliveries {
		result = append(result, openAPIAlertDelivery(delivery))
	}
	return result
}

func openAPIAlertDelivery(delivery control.AlertDelivery) generated.AlertDelivery {
	var lastError *string
	if delivery.LastError != "" {
		lastError = &delivery.LastError
	}
	var applicationID *string
	if delivery.ApplicationID != "" {
		applicationID = &delivery.ApplicationID
	}
	return generated.AlertDelivery{
		Id:            delivery.ID,
		ApplicationId: applicationID,
		AlertRuleId:   delivery.AlertRuleID,
		AlertRuleName: delivery.AlertRuleName,
		EventId:       delivery.EventID,
		EventType:     generated.AlertDeliveryEventType(delivery.EventType),
		Severity:      generated.AlertDeliverySeverity(delivery.Severity),
		Target:        delivery.Target,
		Status:        generated.AlertDeliveryStatus(delivery.Status),
		Attempts:      delivery.Attempts,
		LastError:     lastError,
		CreatedAt:     delivery.CreatedAt,
		DeliveredAt:   delivery.DeliveredAt,
	}
}
