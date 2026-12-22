package httpapi

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *strictServer) ListPolicies(ctx context.Context, request generated.ListPoliciesRequestObject) (generated.ListPoliciesResponseObject, error) {
	query := control.PolicyQuery{Scope: tenancy.FromContext(ctx), Archived: request.Params.Archived != nil && *request.Params.Archived}
	summaries, err := s.server.store.ListPolicies(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]generated.PolicySummary, len(summaries))
	for i, summary := range summaries {
		items[i] = openAPIPolicySummary(summary)
	}
	return generated.ListPolicies200JSONResponse{Items: items}, nil
}

func (s *strictServer) ListPolicyAlgorithms(context.Context, generated.ListPolicyAlgorithmsRequestObject) (generated.ListPolicyAlgorithmsResponseObject, error) {
	return generated.ListPolicyAlgorithms200JSONResponse(openAPIPolicyAlgorithmCatalog(control.Algorithms)), nil
}

func (s *strictServer) CreatePolicy(ctx context.Context, request generated.CreatePolicyRequestObject) (generated.CreatePolicyResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	draft := control.PolicyDraft{
		Name:          request.Body.Name,
		Description:   stringFromPointer(request.Body.Description),
		ApplicationID: stringFromPointer(request.Body.ApplicationId),
		Note:          stringFromPointer(request.Body.Note),
	}
	if request.Body.Action != nil {
		draft.Action = string(*request.Body.Action)
	}
	if request.Body.Rules != nil {
		draft.Rules = controlRules(*request.Body.Rules)
	}
	policy, err := s.server.store.CreatePolicy(ctx, draft)
	if err != nil {
		return nil, err
	}
	return generated.CreatePolicy201JSONResponse(policyBody(ctx, policy)), nil
}

func (s *strictServer) GetPolicy(ctx context.Context, request generated.GetPolicyRequestObject) (generated.GetPolicyResponseObject, error) {
	policy, err := s.server.store.GetPolicy(ctx, request.PolicyID)
	if err != nil {
		return nil, err
	}
	return generated.GetPolicy200JSONResponse(policyBody(ctx, policy)), nil
}

func (s *strictServer) UpdatePolicy(ctx context.Context, request generated.UpdatePolicyRequestObject) (generated.UpdatePolicyResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	patch := control.PolicyPatch{ExpectedRevision: request.Body.ExpectedRevision, Name: request.Body.Name, Description: request.Body.Description, Archived: request.Body.Archived}
	policy, err := s.server.store.UpdatePolicy(ctx, request.PolicyID, patch)
	if err != nil {
		return nil, err
	}
	return generated.UpdatePolicy200JSONResponse(policyBody(ctx, policy)), nil
}

// CreatePolicyVersion answers 201 with a new version, or 200 with the
// existing version that already holds the same rules.
func (s *strictServer) CreatePolicyVersion(ctx context.Context, request generated.CreatePolicyVersionRequestObject) (generated.CreatePolicyVersionResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	version, created, err := s.server.store.CreatePolicyVersion(ctx, request.PolicyID, controlRules(request.Body.Rules), stringFromPointer(request.Body.Note), request.Body.BasedOnLatest)
	switch {
	case err != nil:
		return nil, err
	case created:
		return generated.CreatePolicyVersion201JSONResponse(openAPIPolicyVersion(version)), nil
	}
	return generated.CreatePolicyVersion200JSONResponse(openAPIPolicyVersion(version)), nil
}

func (s *strictServer) GetPolicyVersion(ctx context.Context, request generated.GetPolicyVersionRequestObject) (generated.GetPolicyVersionResponseObject, error) {
	if request.Version < 1 || request.Version > control.MaxPolicyVersion {
		return nil, control.InvalidField("/version", control.FieldOutOfRange, fmt.Sprintf("must be between 1 and %d", control.MaxPolicyVersion))
	}
	version, err := s.server.store.GetPolicyVersion(ctx, request.PolicyID, request.Version)
	if err != nil {
		return nil, err
	}
	return generated.GetPolicyVersion200JSONResponse(openAPIPolicyVersion(version)), nil
}

func (s *strictServer) RestorePolicyDefaults(ctx context.Context, request generated.RestorePolicyDefaultsRequestObject) (generated.RestorePolicyDefaultsResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	action := "block"
	if request.Body.Action != nil {
		action = string(*request.Body.Action)
	}
	version, created, err := s.server.store.RestorePolicyDefaults(ctx, request.PolicyID, action, request.Body.BasedOnLatest)
	switch {
	case err != nil:
		return nil, err
	case created:
		return generated.RestorePolicyDefaults201JSONResponse(openAPIPolicyVersion(version)), nil
	}
	return generated.RestorePolicyDefaults200JSONResponse(openAPIPolicyVersion(version)), nil
}

func (s *strictServer) ValidatePolicyRules(_ context.Context, request generated.ValidatePolicyRulesRequestObject) (generated.ValidatePolicyRulesResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	validation := control.ValidateRules(controlRules(request.Body.Rules))
	problems := make([]generated.FieldError, len(validation.Problems))
	for i, problem := range validation.Problems {
		problems[i] = generated.FieldError{Path: problem.Path, Code: generated.FieldErrorCode(problem.Code), Message: problem.Message}
	}
	return generated.ValidatePolicyRules200JSONResponse{Valid: validation.Valid, Problems: problems}, nil
}

func (s *strictServer) TestPolicyRule(ctx context.Context, request generated.TestPolicyRuleRequestObject) (generated.TestPolicyRuleResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	body := request.Body
	rule := controlRule(body.Rule)
	problems := control.ValidateRule(rule, "/rule")
	if event := body.Event; event != nil {
		if !event.Type.Valid() {
			problems = append(problems, control.FieldError{Path: "/event/type", Code: control.FieldInvalidFormat, Message: "must be attack, hook, performance, crash or error"})
		}
		if event.Hook == "" {
			problems = append(problems, control.FieldError{Path: "/event/hook", Code: control.FieldTooShort, Message: "must not be empty"})
		}
	}
	if len(problems) > 0 {
		return nil, control.ValidationError{Fields: problems}
	}
	var event control.SecurityEvent
	switch eventID := stringFromPointer(body.EventId); {
	case (body.Event == nil) == (eventID == ""):
		return nil, control.InvalidField("", control.FieldInvalid, "must name exactly one of event and event_id")
	case body.Event != nil:
		event = control.SecurityEvent{
			Type:       string(body.Event.Type),
			Hook:       body.Event.Hook,
			Algorithm:  stringFromPointer(body.Event.Algorithm),
			Severity:   stringFromPointer(body.Event.Severity),
			Message:    stringFromPointer(body.Event.Message),
			Attributes: copyStringAnyMap(mapFromPointer(body.Event.Attributes)),
		}
	default:
		stored, err := s.server.store.GetEvent(ctx, eventID)
		if errors.Is(err, control.ErrNotFound) {
			return nil, control.InvalidField("/event_id", control.FieldNotFound, "does not name an event")
		}
		if err != nil {
			return nil, err
		}
		event = stored
	}
	result := control.TestRule(rule, event)
	checks := make([]generated.RuleCheck, len(result.Checks))
	for i, check := range result.Checks {
		checks[i] = generated.RuleCheck{Path: check.Path, Expected: check.Expected, Actual: nonZero(check.Actual), Matched: check.Matched}
	}
	return generated.TestPolicyRule200JSONResponse{Matched: result.Matched, Action: result.Action, Algorithm: result.Algorithm, Confidence: result.Confidence, Checks: checks}, nil
}

func (s *strictServer) ListPolicyAssignments(ctx context.Context, request generated.ListPolicyAssignmentsRequestObject) (generated.ListPolicyAssignmentsResponseObject, error) {
	query := control.AssignmentQuery{Scope: tenancy.FromContext(ctx), ApplicationID: stringFromPointer(request.Params.ApplicationId)}
	list, err := s.server.store.ListPolicyAssignments(ctx, query)
	if err != nil {
		return nil, err
	}
	return generated.ListPolicyAssignments200JSONResponse{Items: openAPIAssignments(list.Items), Revision: int(list.Revision)}, nil
}

func (s *strictServer) ListPolicyCoverage(ctx context.Context, request generated.ListPolicyCoverageRequestObject) (generated.ListPolicyCoverageResponseObject, error) {
	coverage, err := s.server.store.PolicyCoverage(ctx, control.AssignmentQuery{Scope: tenancy.FromContext(ctx), ApplicationID: stringFromPointer(request.Params.ApplicationId)})
	if err != nil {
		return nil, err
	}
	items := make([]generated.PolicyCoverage, len(coverage))
	for i, item := range coverage {
		items[i] = openAPIPolicyCoverage(item)
	}
	return generated.ListPolicyCoverage200JSONResponse{Items: items}, nil
}

func (s *strictServer) ListPolicyAssignmentHistory(ctx context.Context, request generated.ListPolicyAssignmentHistoryRequestObject) (generated.ListPolicyAssignmentHistoryResponseObject, error) {
	params := request.Params
	query := control.AssignmentHistoryQuery{
		Scope: control.PolicyScope{Kind: control.ScopeKind(params.ScopeKind), ApplicationID: stringFromPointer(params.ApplicationId), EnvironmentID: stringFromPointer(params.EnvironmentId)},
		Limit: 50,
	}
	if err := (control.AssignmentDraft{Scope: query.Scope, Action: control.UnassignPolicy}).Validate(); err != nil {
		return nil, queryProblems(err, "/scope")
	}
	if params.Limit != nil {
		if *params.Limit < 1 || *params.Limit > 200 {
			return nil, control.InvalidField("/limit", control.FieldOutOfRange, "must be between 1 and 200")
		}
		query.Limit = *params.Limit
	}
	if cursor := stringFromPointer(params.Cursor); cursor != "" {
		before, err := control.ParseHistoryCursor(query.Scope, cursor)
		if err != nil {
			return nil, err
		}
		query.Before = before
	}
	page, err := s.server.store.ListPolicyAssignmentHistory(ctx, query)
	if err != nil {
		return nil, err
	}
	return generated.ListPolicyAssignmentHistory200JSONResponse{Items: openAPIAssignments(page.Items), NextCursor: nonZero(page.NextCursor)}, nil
}

func (s *strictServer) PreviewPolicyAssignment(ctx context.Context, request generated.PreviewPolicyAssignmentRequestObject) (generated.PreviewPolicyAssignmentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	body := request.Body
	draft := controlAssignmentDraft(body.Scope, string(body.Action), body.PolicyId, body.Version, body.CanaryPercent, body.AssignmentId)
	if err := draft.Validate(); err != nil {
		return nil, err
	}
	preview, err := s.server.store.PreviewPolicyAssignment(ctx, draft)
	if err != nil {
		return nil, err
	}
	return generated.PreviewPolicyAssignment200JSONResponse(openAPIAssignmentPreview(preview)), nil
}

// CreatePolicyAssignment makes an assignment change. A restore that names
// another scope's assignment is refused like any write outside the caller's
// reach: 403 and an access.denied entry.
func (s *strictServer) CreatePolicyAssignment(ctx context.Context, request generated.CreatePolicyAssignmentRequestObject) (generated.CreatePolicyAssignmentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	body := request.Body
	draft := controlAssignmentDraft(body.Scope, string(body.Action), body.PolicyId, body.Version, body.CanaryPercent, body.AssignmentId)
	if err := draft.Validate(); err != nil {
		return nil, err
	}
	if body.ExpectedRevision < 0 {
		return nil, control.InvalidField("/expected_revision", control.FieldOutOfRange, "must be at least 0")
	}
	row, err := s.server.store.ChangePolicyAssignment(ctx, draft, int64(body.ExpectedRevision))
	switch {
	case errors.Is(err, control.ErrAssignmentNotInScope) && !entitlementScope(ctx).IsAll():
		// authorize records the refusal of an app-scoped caller.
		return nil, control.ErrForbidden
	case errors.Is(err, control.ErrAssignmentNotInScope):
		return nil, s.server.denyWrite(ctx, "CreatePolicyAssignment")
	case err != nil:
		return nil, err
	}
	return generated.CreatePolicyAssignment201JSONResponse(openAPIAssignment(row)), nil
}

func controlAssignmentDraft(scope generated.PolicyScope, action string, policyID *string, version *int, percent *int, assignmentID *string) control.AssignmentDraft {
	return control.AssignmentDraft{
		Scope:         controlScope(scope),
		Action:        control.AssignmentAction(action),
		PolicyID:      policyID,
		Version:       version,
		CanaryPercent: percent,
		AssignmentID:  assignmentID,
	}
}

// queryProblems moves field problems found on a body-shaped value to the
// query parameters they came from.
func queryProblems(err error, prefix string) error {
	var validation control.ValidationError
	if !errors.As(err, &validation) {
		return err
	}
	fields := make([]control.FieldError, len(validation.Fields))
	for i, field := range validation.Fields {
		field.Path = strings.TrimPrefix(field.Path, prefix)
		if field.Path == "/kind" {
			field.Path = "/scope_kind"
		}
		fields[i] = field
	}
	return control.ValidationError{Fields: fields}
}

func mapFromPointer(value *map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	return *value
}

// openAPIPolicyAlgorithmCatalog groups the algorithms, which come sorted by
// hook, under their hooks.
func openAPIPolicyAlgorithmCatalog(algorithms []control.Algorithm) generated.PolicyAlgorithmCatalog {
	items := []generated.PolicyAlgorithm{}
	for _, algorithm := range algorithms {
		if len(items) == 0 || items[len(items)-1].Hook != algorithm.Hook {
			items = append(items, generated.PolicyAlgorithm{Hook: algorithm.Hook})
		}
		item := &items[len(items)-1]
		item.Algorithms = append(item.Algorithms, generated.Algorithm{Id: algorithm.ID, Title: algorithm.Title, Description: algorithm.Description})
	}
	return generated.PolicyAlgorithmCatalog{Items: items}
}
