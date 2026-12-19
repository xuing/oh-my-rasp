package httpapi

import (
	"context"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListPolicies(context.Context, generated.ListPoliciesRequestObject) (generated.ListPoliciesResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListPolicyAlgorithms(context.Context, generated.ListPolicyAlgorithmsRequestObject) (generated.ListPolicyAlgorithmsResponseObject, error) {
	return generated.ListPolicyAlgorithms200JSONResponse(openAPIPolicyAlgorithmCatalog(control.SupportedPolicyAlgorithmCatalog())), nil
}

func (s *strictServer) CreatePolicy(context.Context, generated.CreatePolicyRequestObject) (generated.CreatePolicyResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetPolicy(context.Context, generated.GetPolicyRequestObject) (generated.GetPolicyResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdatePolicy(context.Context, generated.UpdatePolicyRequestObject) (generated.UpdatePolicyResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CreatePolicyVersion(context.Context, generated.CreatePolicyVersionRequestObject) (generated.CreatePolicyVersionResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) GetPolicyVersion(context.Context, generated.GetPolicyVersionRequestObject) (generated.GetPolicyVersionResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) RestorePolicyDefaults(context.Context, generated.RestorePolicyDefaultsRequestObject) (generated.RestorePolicyDefaultsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ValidatePolicyRules(context.Context, generated.ValidatePolicyRulesRequestObject) (generated.ValidatePolicyRulesResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) TestPolicyRule(context.Context, generated.TestPolicyRuleRequestObject) (generated.TestPolicyRuleResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListPolicyAssignments(context.Context, generated.ListPolicyAssignmentsRequestObject) (generated.ListPolicyAssignmentsResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListPolicyAssignmentHistory(context.Context, generated.ListPolicyAssignmentHistoryRequestObject) (generated.ListPolicyAssignmentHistoryResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) PreviewPolicyAssignment(context.Context, generated.PreviewPolicyAssignmentRequestObject) (generated.PreviewPolicyAssignmentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CreatePolicyAssignment(context.Context, generated.CreatePolicyAssignmentRequestObject) (generated.CreatePolicyAssignmentResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func openAPIPolicyAlgorithmCatalog(catalog control.PolicyAlgorithmCatalog) generated.PolicyAlgorithmCatalog {
	items := make([]generated.PolicyAlgorithm, 0, len(catalog.Items))
	for _, item := range catalog.Items {
		items = append(items, generated.PolicyAlgorithm{
			Hook:       item.Hook,
			Algorithms: append([]string{}, item.Algorithms...),
		})
	}
	return generated.PolicyAlgorithmCatalog{Items: items}
}
