package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListAlertRules(context.Context, generated.ListAlertRulesRequestObject) (generated.ListAlertRulesResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CreateAlertRule(context.Context, generated.CreateAlertRuleRequestObject) (generated.CreateAlertRuleResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetAlertRule(context.Context, generated.GetAlertRuleRequestObject) (generated.GetAlertRuleResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateAlertRule(context.Context, generated.UpdateAlertRuleRequestObject) (generated.UpdateAlertRuleResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) DeleteAlertRule(context.Context, generated.DeleteAlertRuleRequestObject) (generated.DeleteAlertRuleResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) TestAlertTarget(context.Context, generated.TestAlertTargetRequestObject) (generated.TestAlertTargetResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListAlertDeliveries(context.Context, generated.ListAlertDeliveriesRequestObject) (generated.ListAlertDeliveriesResponseObject, error) {
	return nil, control.ErrNotImplemented
}
