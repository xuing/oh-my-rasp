package httpapi

import (
	"context"
	"strconv"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// nonZero points at value, or is nil for the zero value: an optional member
// that is absent rather than empty.
func nonZero[T comparable](value T) *T {
	var zero T
	if value == zero {
		return nil
	}
	return &value
}

func openAPIPolicySummary(policy control.PolicySummary) generated.PolicySummary {
	return generated.PolicySummary{
		Revision:        policy.Revision,
		Id:              policy.ID,
		Name:            policy.Name,
		Description:     policy.Description,
		ApplicationId:   nonZero(policy.ApplicationID),
		ApplicationName: nonZero(policy.ApplicationName),
		LatestVersion:   nonZero(policy.LatestVersion),
		AssignmentCount: policy.AssignmentCount,
		ArchivedAt:      policy.ArchivedAt,
		CreatedAt:       policy.CreatedAt,
		UpdatedAt:       policy.UpdatedAt,
	}
}

// policyBody is the policy as the caller of ctx sees it: only the
// assignments in their scope.
func policyBody(ctx context.Context, policy control.Policy) generated.Policy {
	return openAPIPolicy(policy.VisibleTo(tenancy.FromContext(ctx)))
}

func openAPIPolicy(policy control.Policy) generated.Policy {
	summary := openAPIPolicySummary(policy.PolicySummary)
	versions := make([]generated.PolicyVersionSummary, len(policy.Versions))
	for i, version := range policy.Versions {
		versions[i] = openAPIPolicyVersionSummary(version)
	}
	return generated.Policy{
		Revision:        summary.Revision,
		Id:              summary.Id,
		Name:            summary.Name,
		Description:     summary.Description,
		ApplicationId:   summary.ApplicationId,
		ApplicationName: summary.ApplicationName,
		LatestVersion:   summary.LatestVersion,
		AssignmentCount: summary.AssignmentCount,
		ArchivedAt:      summary.ArchivedAt,
		CreatedAt:       summary.CreatedAt,
		UpdatedAt:       summary.UpdatedAt,
		Versions:        versions,
		Assignments:     openAPIAssignments(policy.Assignments),
	}
}

func openAPIPolicyVersionSummary(version control.PolicyVersionSummary) generated.PolicyVersionSummary {
	return generated.PolicyVersionSummary{
		Version:   version.Version,
		RuleCount: version.RuleCount,
		Note:      nonZero(version.Note),
		CreatedBy: openAPIActorRef(version.CreatedBy),
		CreatedAt: version.CreatedAt,
	}
}

func openAPIPolicyVersion(version control.PolicyVersion) generated.PolicyVersion {
	summary := openAPIPolicyVersionSummary(version.PolicyVersionSummary)
	return generated.PolicyVersion{
		PolicyId:  version.PolicyID,
		Version:   summary.Version,
		RuleCount: summary.RuleCount,
		Note:      summary.Note,
		CreatedBy: summary.CreatedBy,
		CreatedAt: summary.CreatedAt,
		Rules:     openAPIRules(version.Rules),
	}
}

// openAPIActorRef is openAPIActor for a record that may name no actor.
func openAPIActorRef(actor *control.RecordedActor) *generated.Actor {
	if actor == nil {
		return nil
	}
	out := openAPIActor(*actor)
	return &out
}

func openAPIPolicyRef(ref *control.PolicyRef) *generated.PolicyRef {
	if ref == nil {
		return nil
	}
	return &generated.PolicyRef{PolicyId: ref.PolicyID, PolicyName: ref.PolicyName, Version: ref.Version}
}

func openAPIScopeView(scope control.ScopeView) generated.PolicyScopeView {
	return generated.PolicyScopeView{
		Kind:            generated.ScopeKind(scope.Kind),
		ApplicationId:   nonZero(scope.ApplicationID),
		ApplicationName: nonZero(scope.ApplicationName),
		EnvironmentId:   nonZero(scope.EnvironmentID),
		EnvironmentName: nonZero(scope.EnvironmentName),
	}
}

func openAPIScopeViews(scopes []control.ScopeView) []generated.PolicyScopeView {
	views := make([]generated.PolicyScopeView, len(scopes))
	for i, scope := range scopes {
		views[i] = openAPIScopeView(scope)
	}
	return views
}

func openAPIAssignment(row control.PolicyAssignment) generated.PolicyAssignment {
	assignment := generated.PolicyAssignment{
		Id:           row.ID,
		Scope:        openAPIScopeView(row.Scope),
		Target:       openAPIPolicyRef(row.Target),
		Baseline:     openAPIPolicyRef(row.Baseline),
		RestoredFrom: nonZero(row.RestoredFrom),
		CreatedBy:    openAPIActorRef(&row.CreatedBy),
		CreatedAt:    row.CreatedAt,
		SupersededAt: row.SupersededAt,
	}
	if row.Target != nil {
		assignment.CanaryPercent = &row.CanaryPercent
	}
	return assignment
}

func openAPIAssignments(rows []control.PolicyAssignment) []generated.PolicyAssignment {
	assignments := make([]generated.PolicyAssignment, len(rows))
	for i, row := range rows {
		assignments[i] = openAPIAssignment(row)
	}
	return assignments
}

func openAPIAssignmentPreview(preview control.AssignmentPreview) generated.PolicyAssignmentPreview {
	result := generated.PolicyAssignmentPreview{
		Revision:              int(preview.Revision),
		Target:                openAPIPolicyRef(preview.Target),
		Baseline:              openAPIPolicyRef(preview.Baseline),
		AffectedAgents:        preview.AffectedAgents,
		Changes:               make([]generated.PolicyChange, len(preview.Changes)),
		SmallestCanaryPercent: nonZero(preview.SmallestCanaryPercent),
		OverriddenScopes:      openAPIScopeViews(preview.OverriddenScopes),
	}
	for i, change := range preview.Changes {
		result.Changes[i] = generated.PolicyChange{From: openAPIPolicyRef(change.From), To: openAPIPolicyRef(change.To), Agents: change.Agents}
	}
	if preview.Target != nil {
		result.CanaryPercent = &preview.CanaryPercent
	}
	return result
}

func openAPIPolicyCoverage(coverage control.PolicyCoverage) generated.PolicyCoverage {
	result := generated.PolicyCoverage{
		ApplicationId: coverage.ApplicationID,
		EnvironmentId: coverage.EnvironmentID,
		Agents:        coverage.Agents,
		Running:       make([]generated.PolicyShare, len(coverage.Running)),
		ReportingOnly: coverage.ReportingOnly,
	}
	if coverage.Assignment != nil {
		assignment := openAPIAssignment(*coverage.Assignment)
		result.Assignment = &assignment
	}
	for i, share := range coverage.Running {
		result.Running[i] = generated.PolicyShare{Policy: openAPIPolicyRef(share.Policy), Agents: share.Agents}
	}
	return result
}

func controlScope(scope generated.PolicyScope) control.PolicyScope {
	return control.PolicyScope{
		Kind:          control.ScopeKind(scope.Kind),
		ApplicationID: stringFromPointer(scope.ApplicationId),
		EnvironmentID: stringFromPointer(scope.EnvironmentId),
	}
}

func intFromPointer(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}

func controlRules(inputs []generated.RuleInput) []control.Rule {
	rules := make([]control.Rule, len(inputs))
	for i, input := range inputs {
		rules[i] = controlRule(input)
	}
	return rules
}

func controlRule(input generated.RuleInput) control.Rule {
	rule := control.Rule{
		ID:             stringFromPointer(input.Id),
		Name:           input.Name,
		Hook:           input.Hook,
		Algorithm:      stringFromPointer(input.Algorithm),
		Severity:       stringFromPointer(input.Severity),
		Expression:     stringFromPointer(input.Expression),
		Description:    stringFromPointer(input.Description),
		OutsideRequest: input.OutsideRequest,
	}
	if input.Action != nil {
		rule.Action = string(*input.Action)
	}
	if input.Type != nil {
		rule.Type = string(*input.Type)
	}
	if input.Tags != nil {
		rule.Tags = *input.Tags
	}
	if input.When != nil {
		rule.When = make([]declarative.Predicate, len(*input.When))
		for j, predicate := range *input.When {
			rule.When[j] = declarative.Predicate(predicate)
		}
	}
	return rule
}

func openAPIAgent(view control.AgentView) generated.Agent {
	agent := generated.Agent{
		Revision:       view.Revision,
		Id:             view.ID,
		ApplicationId:  view.ApplicationID,
		EnvironmentId:  view.EnvironmentID,
		Hostname:       view.Hostname,
		Alias:          nonZero(view.Alias),
		DisplayName:    view.DisplayName(),
		Runtime:        view.Runtime,
		Version:        view.Version,
		Status:         generated.AgentStatus(view.Connectivity),
		ReportedStatus: nonZero(view.Status),
		VersionStatus:  generated.AgentVersionStatus(view.VersionStatus),
		PolicyStatus:   generated.AgentPolicyStatus(view.PolicyStatus),
		LastSeenAt:     view.LastSeenAt,
		RegisteredAt:   view.RegisteredAt,
		IgnoredAt:      nonZero(view.IgnoredAt),
		RuntimeState:   openAPIAgentRuntimeState(view.RuntimeState),
	}
	agent.InstalledPolicy = openAPIPolicyRef(view.Installed)
	if effective := view.Effective; effective != nil {
		agent.EffectivePolicy = &generated.EffectivePolicy{
			PolicyId:     effective.PolicyID,
			PolicyName:   effective.PolicyName,
			Version:      effective.Version,
			ScopeKind:    generated.ScopeKind(effective.ScopeKind),
			AssignmentId: effective.AssignmentID,
			Rollout:      generated.EffectivePolicyRollout(effective.Rollout),
		}
	}
	return agent
}

// openAPIAgentPolicyDocument is the document an agent pulls. An assigned
// version is active and goes to every agent the pull reaches, so its
// canary_percent is 100; published_at is when it was assigned.
func openAPIAgentPolicyDocument(document control.AgentPolicy) generated.AgentPolicyDocument {
	config := openAPIApplicationConfig(document.Config)
	result := generated.AgentPolicyDocument{Status: "empty", Rules: openAPIRules(document.Rules), Config: &config}
	if document.PolicyID != "" {
		result.PolicyId, result.Status, result.CanaryPercent = &document.PolicyID, "active", 100
		result.Version, result.CreatedAt, result.PublishedAt = document.Version, document.CreatedAt, nonZero(document.AssignedAt)
	}
	return result
}

// controlAgentQuery checks the agent list's parameters, which the generated
// server does not.
func controlAgentQuery(ctx context.Context, params generated.ListAgentsParams) (control.AgentQuery, error) {
	query := control.AgentQuery{
		Scope:          tenancy.FromContext(ctx),
		ApplicationID:  stringFromPointer(params.ApplicationId),
		EnvironmentID:  stringFromPointer(params.EnvironmentId),
		IncludeIgnored: params.Ignored != nil && *params.Ignored,
		Search:         stringFromPointer(params.Q),
		Limit:          100,
		Offset:         intFromPointer(params.Offset),
	}
	var fields []control.FieldError
	add := func(path string, code string, message string) {
		fields = append(fields, control.FieldError{Path: path, Code: code, Message: message})
	}
	if params.Status != nil {
		if !params.Status.Valid() {
			add("/status", control.FieldInvalidFormat, "must be online or offline")
		}
		query.Connectivity = string(*params.Status)
	}
	if params.VersionStatus != nil {
		for _, status := range *params.VersionStatus {
			if !status.Valid() {
				add("/version_status", control.FieldInvalidFormat, "must name version statuses")
			}
			query.VersionStatuses = append(query.VersionStatuses, string(status))
		}
	}
	if params.PolicyStatus != nil {
		for _, status := range *params.PolicyStatus {
			if !status.Valid() {
				add("/policy_status", control.FieldInvalidFormat, "must name policy statuses")
			}
			query.PolicyStatuses = append(query.PolicyStatuses, string(status))
		}
	}
	if len(query.VersionStatuses) > 5 {
		add("/version_status", control.FieldTooLong, "must name at most 5 statuses")
	}
	if len(query.PolicyStatuses) > 5 {
		add("/policy_status", control.FieldTooLong, "must name at most 5 statuses")
	}
	if utf8.RuneCountInString(query.Search) > 200 {
		add("/q", control.FieldTooLong, "must be at most 200 characters")
	}
	if params.Limit != nil {
		if *params.Limit < 1 || *params.Limit > 500 {
			add("/limit", control.FieldOutOfRange, "must be between 1 and 500")
		}
		query.Limit = *params.Limit
	}
	if query.Offset < 0 {
		add("/offset", control.FieldOutOfRange, "must be at least 0")
	}
	if len(fields) > 0 {
		return control.AgentQuery{}, control.ValidationError{Fields: fields}
	}
	return query, nil
}

func controlAgentPatch(body generated.AgentPatch) (control.AgentPatch, error) {
	switch {
	case body.Alias == nil && body.Ignored == nil:
		return control.AgentPatch{}, control.InvalidField("", control.FieldRequired, "must change at least one member")
	case body.Alias != nil && utf8.RuneCountInString(*body.Alias) > 80:
		return control.AgentPatch{}, control.InvalidField("/alias", control.FieldTooLong, "must be at most 80 characters")
	}
	return control.AgentPatch{ExpectedRevision: body.ExpectedRevision, Alias: body.Alias, Ignored: body.Ignored}, nil
}

// checkIDList checks an id list body: 1 to 500 distinct, non-empty ids.
func checkIDList(ids []string) error {
	switch {
	case len(ids) == 0:
		return control.InvalidField("/ids", control.FieldTooShort, "must name at least one id")
	case len(ids) > 500:
		return control.InvalidField("/ids", control.FieldTooLong, "must name at most 500 ids")
	}
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		path := "/ids/" + strconv.Itoa(i)
		switch {
		case id == "":
			return control.InvalidField(path, control.FieldTooShort, "must not be empty")
		case seen[id]:
			return control.InvalidField(path, control.FieldConflict, "repeats an earlier id")
		}
		seen[id] = true
	}
	return nil
}
