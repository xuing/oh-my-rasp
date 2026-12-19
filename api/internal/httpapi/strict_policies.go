package httpapi

import (
	"context"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) ListPolicies(ctx context.Context, _ generated.ListPoliciesRequestObject) (generated.ListPoliciesResponseObject, error) {
	policies, err := s.visiblePolicies(ctx)
	if err != nil {
		return nil, err
	}
	return generated.ListPolicies200JSONResponse{
		Items: openAPIPolicySets(policies),
	}, nil
}

func (s *strictServer) ListPolicyAlgorithms(context.Context, generated.ListPolicyAlgorithmsRequestObject) (generated.ListPolicyAlgorithmsResponseObject, error) {
	return generated.ListPolicyAlgorithms200JSONResponse(openAPIPolicyAlgorithmCatalog(control.SupportedPolicyAlgorithmCatalog())), nil
}

func (s *strictServer) CreatePolicy(ctx context.Context, request generated.CreatePolicyRequestObject) (generated.CreatePolicyResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := control.PolicySet{ApplicationID: stringFromPointer(request.Body.ApplicationId), Name: request.Body.Name}
	if request.Body.Description != nil {
		input.Description = *request.Body.Description
	}
	policy, err := s.server.store.CreatePolicy(ctx, userFromContext(ctx).ID, input)
	if err != nil {
		return nil, err
	}
	return generated.CreatePolicy201JSONResponse(openAPIPolicySet(policy)), nil
}

func (s *strictServer) CreatePolicyVersion(ctx context.Context, request generated.CreatePolicyVersionRequestObject) (generated.CreatePolicyVersionResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	policy, err := s.server.store.AddPolicyVersion(ctx, userFromContext(ctx).ID, request.PolicyID, controlRulesFromOpenAPI(request.Body.Rules))
	if err != nil {
		return nil, err
	}
	return generated.CreatePolicyVersion201JSONResponse(openAPIPolicySet(policy)), nil
}

func (s *strictServer) UpdatePolicyVersionRules(ctx context.Context, request generated.UpdatePolicyVersionRulesRequestObject) (generated.UpdatePolicyVersionRulesResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	policy, err := s.server.store.UpdatePolicyVersionRules(ctx, userFromContext(ctx).ID, request.PolicyID, request.Version, controlRulesFromOpenAPI(request.Body.Rules))
	if err != nil {
		return nil, err
	}
	return generated.UpdatePolicyVersionRules200JSONResponse(openAPIPolicySet(policy)), nil
}

func (s *strictServer) RestoreDefaultPolicy(ctx context.Context, request generated.RestoreDefaultPolicyRequestObject) (generated.RestoreDefaultPolicyResponseObject, error) {
	policy, err := s.server.store.RestoreDefaultPolicy(ctx, userFromContext(ctx).ID, request.PolicyID)
	if err != nil {
		return nil, err
	}
	return generated.RestoreDefaultPolicy200JSONResponse(openAPIPolicySet(policy)), nil
}

func (s *strictServer) ValidatePolicyRules(ctx context.Context, request generated.ValidatePolicyRulesRequestObject) (generated.ValidatePolicyRulesResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	validation := s.server.store.ValidateRules(ctx, controlRulesFromOpenAPI(request.Body.Rules))
	return generated.ValidatePolicyRules200JSONResponse(openAPIRuleValidation(validation)), nil
}

func (s *strictServer) TestPolicyRule(ctx context.Context, request generated.TestPolicyRuleRequestObject) (generated.TestPolicyRuleResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	result := s.server.store.TestRule(ctx, controlRuleFromOpenAPI(request.Body.Rule), controlSecurityEventFromOpenAPI(request.Body.Event, ""))
	return generated.TestPolicyRule200JSONResponse(openAPIRuleTestResult(result)), nil
}

func (s *strictServer) RolloutPolicy(ctx context.Context, request generated.RolloutPolicyRequestObject) (generated.RolloutPolicyResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	rollout := control.PolicyRollout{
		Version:       request.Body.Version,
		CanaryPercent: request.Body.CanaryPercent,
	}
	if request.Body.ApplicationId != nil {
		rollout.ApplicationID = *request.Body.ApplicationId
	}
	if request.Body.EnvironmentId != nil {
		rollout.EnvironmentID = *request.Body.EnvironmentId
	}
	policy, err := s.server.store.RolloutPolicy(ctx, userFromContext(ctx).ID, request.PolicyID, rollout)
	if err != nil {
		return nil, err
	}
	return generated.RolloutPolicy200JSONResponse(openAPIPolicySet(policy)), nil
}

func (s *strictServer) RollbackPolicy(ctx context.Context, request generated.RollbackPolicyRequestObject) (generated.RollbackPolicyResponseObject, error) {
	policy, err := s.server.store.RollbackPolicy(ctx, userFromContext(ctx).ID, request.PolicyID)
	if err != nil {
		return nil, err
	}
	return generated.RollbackPolicy200JSONResponse(openAPIPolicySet(policy)), nil
}

func openAPIPolicySets(policies []control.PolicySet) []generated.PolicySet {
	result := make([]generated.PolicySet, 0, len(policies))
	for _, policy := range policies {
		result = append(result, openAPIPolicySet(policy))
	}
	return result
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

func openAPIPolicySet(policy control.PolicySet) generated.PolicySet {
	var active *generated.PolicyVersion
	if policy.Active != nil {
		converted := openAPIPolicyVersion(*policy.Active)
		active = &converted
	}
	return generated.PolicySet{
		ApplicationId: optionalString(policy.ApplicationID), Id: policy.ID,
		Name:        policy.Name,
		Description: policy.Description,
		CreatedAt:   policy.CreatedAt,
		Active:      active,
		Versions:    openAPIPolicyVersions(policy.Versions),
	}
}

func openAPIPolicyVersions(versions []control.PolicyVersion) []generated.PolicyVersion {
	result := make([]generated.PolicyVersion, 0, len(versions))
	for _, version := range versions {
		result = append(result, openAPIPolicyVersion(version))
	}
	return result
}

func openAPIPolicyVersion(version control.PolicyVersion) generated.PolicyVersion {
	var publishedAt *time.Time
	if !version.PublishedAt.IsZero() {
		publishedAt = &version.PublishedAt
	}
	var config *generated.ApplicationConfig
	if version.Config != nil {
		converted := openAPIApplicationConfig(*version.Config)
		config = &converted
	}
	return generated.PolicyVersion{
		Version:       version.Version,
		Status:        version.Status,
		Rules:         openAPIRules(version.Rules),
		CanaryPercent: version.CanaryPercent,
		CreatedAt:     version.CreatedAt,
		PublishedAt:   publishedAt,
		Config:        config,
	}
}

func openAPIRules(rules []control.Rule) []generated.Rule {
	result := make([]generated.Rule, 0, len(rules))
	for _, rule := range rules {
		var kind *generated.RuleType
		if rule.Type != "" {
			value := generated.RuleType(rule.Type)
			kind = &value
		}
		var when *[]generated.RulePredicate
		if rule.When != nil {
			predicates := make([]generated.RulePredicate, len(rule.When))
			for i, p := range rule.When {
				predicates[i] = generated.RulePredicate(p)
			}
			when = &predicates
		}
		result = append(result, generated.Rule{
			Type: kind, OutsideRequest: rule.OutsideRequest, When: when,
			Id:          rule.ID,
			Name:        rule.Name,
			Hook:        rule.Hook,
			Algorithm:   rule.Algorithm,
			Action:      rule.Action,
			Severity:    rule.Severity,
			Expression:  rule.Expression,
			Tags:        append([]string{}, rule.Tags...),
			Description: rule.Description,
		})
	}
	return result
}

func controlRulesFromOpenAPI(rules []generated.RuleInput) []control.Rule {
	result := make([]control.Rule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, controlRuleFromOpenAPI(rule))
	}
	return result
}

func controlRuleFromOpenAPI(rule generated.RuleInput) control.Rule {
	output := control.Rule{
		Name:       rule.Name,
		Hook:       rule.Hook,
		Expression: rule.Expression,
	}
	output.OutsideRequest = rule.OutsideRequest
	if rule.Type != nil {
		output.Type = string(*rule.Type)
	}
	if rule.When != nil {
		for _, p := range *rule.When {
			output.When = append(output.When, declarative.Predicate(p))
		}
	}
	if rule.Id != nil {
		output.ID = *rule.Id
	}
	if rule.Algorithm != nil {
		output.Algorithm = *rule.Algorithm
	}
	if rule.Action != nil {
		output.Action = string(*rule.Action)
	}
	if rule.Severity != nil {
		output.Severity = *rule.Severity
	}
	if rule.Tags != nil {
		output.Tags = append([]string(nil), (*rule.Tags)...)
	}
	if rule.Description != nil {
		output.Description = *rule.Description
	}
	return output
}

func openAPIRuleValidation(validation control.RuleValidation) generated.RuleValidation {
	return generated.RuleValidation{
		Valid:  validation.Valid,
		Errors: append([]string(nil), validation.Errors...),
	}
}

func openAPIRuleTestResult(result control.RuleTestResult) generated.RuleTestResult {
	return generated.RuleTestResult{
		Matched:    result.Matched,
		Action:     result.Action,
		Algorithm:  result.Algorithm,
		Confidence: result.Confidence,
	}
}
