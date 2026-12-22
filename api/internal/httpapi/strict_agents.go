package httpapi

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// The operations in this file serve the Java agent and the daemon. Their
// wire shapes are frozen (testdata/agent_contract): agents in the field are
// not upgraded in step with the control plane.

const (
	maxEventBatchSize             = 200
	maxClientEventIDLength        = 128
	maxRuleOverheadTelemetryBatch = 500
)

var validBatchEventTypes = map[string]bool{
	"attack":      true,
	"hook":        true,
	"performance": true,
	"crash":       true,
	"error":       true,
}

func (s *strictServer) RegisterAgent(ctx context.Context, request generated.RegisterAgentRequestObject) (generated.RegisterAgentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := control.Agent{
		EnvironmentID: request.Body.EnvironmentId,
		Hostname:      request.Body.Hostname,
		Version:       request.Body.Version,
	}
	if request.Body.Runtime != nil {
		input.Runtime = *request.Body.Runtime
	}
	agent, err := s.server.store.RegisterAgent(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.RegisterAgent201JSONResponse(openAPIAgentEnrollment(agent)), nil
}

func (s *strictServer) HeartbeatAgent(ctx context.Context, request generated.HeartbeatAgentRequestObject) (generated.HeartbeatAgentResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	if err := s.authorizeAgent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, "", request.AgentID); err != nil {
		return nil, err
	}
	agent, err := s.server.store.HeartbeatAgent(ctx, request.AgentID, request.Body.Status, controlAgentRuntimeStateFromOpenAPI(request.Body.RuntimeState))
	if err != nil {
		return nil, err
	}
	return generated.HeartbeatAgent200JSONResponse(openAPIAgentEnrollment(agent)), nil
}

func (s *strictServer) GetAgentPolicy(ctx context.Context, request generated.GetAgentPolicyRequestObject) (generated.GetAgentPolicyResponseObject, error) {
	started := time.Now()
	var policy control.AgentPolicy
	err := s.authorizeAgent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, "", request.AgentID)
	if err == nil {
		policy, err = s.server.store.GetAgentPolicy(ctx, request.AgentID)
	}
	err = pullFailure(err)
	s.server.metrics.observePolicyPull(time.Since(started), err)
	if err != nil {
		return nil, err
	}
	return generated.GetAgentPolicy200JSONResponse(openAPIAgentPolicyDocument(policy)), nil
}

// pullFailure keeps a policy pull to the answers the daemon acts on. Only
// agent_not_found (register again) and an explicit empty document (withdraw)
// change what the daemon runs; a bare not-found would read as the withdrawal
// of a policy nobody withdrew, so any that reaches here is the server's
// failure, not the agent's.
func pullFailure(err error) error {
	if errors.Is(err, control.ErrNotFound) && !errors.Is(err, control.ErrAgentNotFound) {
		return fmt.Errorf("%w: the policy could not be resolved", control.ErrUnavailable)
	}
	return err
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
		severity := stringFromPointer(item.Severity)
		if strings.TrimSpace(severity) == "" {
			rejectItem(idx, clientID, "missing_severity", "severity is required")
			continue
		}
		message := strings.TrimSpace(stringFromPointer(item.Message))
		if message == "" {
			rejectItem(idx, clientID, "missing_message", "message is required")
			continue
		}
		if item.PolicyVersion != nil {
			if err := control.ValidateReportedPolicyVersion("/policy_version", *item.PolicyVersion); err != nil {
				rejectItem(idx, clientID, "invalid_policy_version", sentence(err.Error()))
				continue
			}
		}
		occurredAt, err := control.ReportedEventTime(item.OccurredAt)
		if err != nil {
			rejectItem(idx, clientID, "invalid_occurred_at", "occurred_at must be after 0001-01-01T00:00:00Z and before the year 10000")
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
			OccurredAt:    occurredAt,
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

func (s *strictServer) IngestAttackEvent(ctx context.Context, request generated.IngestAttackEventRequestObject) (generated.IngestAttackEventResponseObject, error) {
	event, err := s.ingestEvent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, request.Body, "attack")
	if err != nil {
		return nil, err
	}
	return generated.IngestAttackEvent202JSONResponse(event), nil
}

func (s *strictServer) IngestHookEvent(ctx context.Context, request generated.IngestHookEventRequestObject) (generated.IngestHookEventResponseObject, error) {
	event, err := s.ingestEvent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, request.Body, "hook")
	if err != nil {
		return nil, err
	}
	return generated.IngestHookEvent202JSONResponse(event), nil
}

func (s *strictServer) IngestPerformanceEvent(ctx context.Context, request generated.IngestPerformanceEventRequestObject) (generated.IngestPerformanceEventResponseObject, error) {
	event, err := s.ingestEvent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, request.Body, "performance")
	if err != nil {
		return nil, err
	}
	return generated.IngestPerformanceEvent202JSONResponse(event), nil
}

func (s *strictServer) IngestCrashEvent(ctx context.Context, request generated.IngestCrashEventRequestObject) (generated.IngestCrashEventResponseObject, error) {
	event, err := s.ingestEvent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, request.Body, "crash")
	if err != nil {
		return nil, err
	}
	return generated.IngestCrashEvent202JSONResponse(event), nil
}

func (s *strictServer) IngestErrorEvent(ctx context.Context, request generated.IngestErrorEventRequestObject) (generated.IngestErrorEventResponseObject, error) {
	event, err := s.ingestEvent(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, request.Body, "error")
	if err != nil {
		return nil, err
	}
	return generated.IngestErrorEvent202JSONResponse(event), nil
}

func (s *strictServer) ingestEvent(ctx context.Context, appID string, appSecret string, body *generated.SecurityEventInput, eventType string) (generated.IngestedEvent, error) {
	if body == nil {
		return generated.IngestedEvent{}, control.ErrInvalid
	}
	input, err := controlSecurityEventFromOpenAPI(*body, eventType)
	if err != nil {
		return generated.IngestedEvent{}, err
	}
	if err := s.authorizeAgentReport(ctx, appID, appSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return generated.IngestedEvent{}, err
	}
	if err := control.ValidateReportedPolicyVersion("/policy_version", input.PolicyVersion); err != nil {
		return generated.IngestedEvent{}, err
	}
	event, err := s.server.store.IngestEvent(ctx, input)
	if err != nil {
		return generated.IngestedEvent{}, err
	}
	return openAPIIngestedEvent(event), nil
}

func (s *strictServer) IngestRuleOverhead(ctx context.Context, request generated.IngestRuleOverheadRequestObject) (generated.IngestRuleOverheadResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	body := request.Body
	appID := strings.TrimSpace(body.ApplicationId)
	envID := strings.TrimSpace(body.EnvironmentId)
	agentID := strings.TrimSpace(body.AgentId)
	if appID == "" || envID == "" || agentID == "" {
		return nil, fmt.Errorf("%w: application_id, environment_id, and agent_id are required", control.ErrInvalid)
	}
	if len(body.Samples) == 0 || len(body.Samples) > maxRuleOverheadTelemetryBatch {
		return nil, fmt.Errorf("%w: samples must contain between 1 and %d items", control.ErrInvalid, maxRuleOverheadTelemetryBatch)
	}
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, appID, envID, agentID); err != nil {
		return nil, err
	}

	samples := make([]control.RuleOverheadSample, 0, len(body.Samples))
	for i, sample := range body.Samples {
		ruleID := strings.TrimSpace(sample.RuleId)
		hook := strings.TrimSpace(sample.Hook)
		if ruleID == "" || hook == "" || sample.Executions < 0 {
			return nil, fmt.Errorf("%w: rule_id, hook, and non-negative executions are required", control.ErrInvalid)
		}
		if sample.PolicyVersion != nil {
			if err := control.ValidateReportedPolicyVersion("/samples/"+strconv.Itoa(i)+"/policy_version", *sample.PolicyVersion); err != nil {
				return nil, err
			}
		}
		out := control.RuleOverheadSample{
			BucketStart:   timeFromPointer(sample.BucketStart),
			ApplicationID: appID,
			EnvironmentID: envID,
			PolicyID:      strings.TrimSpace(stringFromPointer(sample.PolicyId)),
			RuleID:        ruleID,
			Hook:          hook,
			Executions:    uint64(sample.Executions),
		}
		if sample.PolicyVersion != nil && *sample.PolicyVersion > 0 {
			out.PolicyVersion = uint32(*sample.PolicyVersion)
		}
		if sample.Blocked != nil && *sample.Blocked > 0 {
			out.Blocked = uint64(*sample.Blocked)
		}
		if sample.TotalNs != nil && *sample.TotalNs > 0 {
			out.TotalNS = uint64(*sample.TotalNs)
		}
		if sample.MaxNs != nil && *sample.MaxNs > 0 {
			out.MaxNS = uint64(*sample.MaxNs)
		}
		samples = append(samples, out)
	}

	if err := s.server.store.RecordRuleOverhead(ctx, samples); err != nil {
		return nil, err
	}
	return generated.IngestRuleOverhead202JSONResponse{Accepted: len(samples)}, nil
}

func (s *strictServer) IngestDependency(ctx context.Context, request generated.IngestDependencyRequestObject) (generated.IngestDependencyResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlDependencyFromOpenAPI(*request.Body)
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, "", input.AgentID); err != nil {
		return nil, err
	}
	dependency, err := s.server.store.IngestDependency(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestDependency202JSONResponse(openAPIReportedDependency(dependency)), nil
}

func (s *strictServer) IngestBaselineFinding(ctx context.Context, request generated.IngestBaselineFindingRequestObject) (generated.IngestBaselineFindingResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	input := controlBaselineFindingFromOpenAPI(*request.Body)
	if err := s.authorizeAgentReport(ctx, request.Params.XOhMyRaspAppID, request.Params.XOhMyRaspAppSecret, input.ApplicationID, input.EnvironmentID, input.AgentID); err != nil {
		return nil, err
	}
	finding, err := s.server.store.IngestBaselineFinding(ctx, input)
	if err != nil {
		return nil, err
	}
	return generated.IngestBaselineFinding202JSONResponse(openAPIReportedBaselineFinding(finding)), nil
}

// openAPIAgentEnrollment answers registration and heartbeat with the policy
// version the agent's effective assignment selects.
func openAPIAgentEnrollment(agent control.Agent) generated.AgentEnrollment {
	var policyID *string
	var policyVersion *int
	if agent.Effective != nil {
		policyID, policyVersion = &agent.Effective.PolicyID, &agent.Effective.Version
	}
	var alias *string
	if agent.Alias != "" {
		alias = &agent.Alias
	}
	var ignoredAt *time.Time
	if !agent.IgnoredAt.IsZero() {
		ignoredAt = &agent.IgnoredAt
	}
	return generated.AgentEnrollment{
		Id:            agent.ID,
		ApplicationId: agent.ApplicationID,
		EnvironmentId: agent.EnvironmentID,
		Hostname:      agent.Hostname,
		Alias:         alias,
		Runtime:       agent.Runtime,
		Version:       agent.Version,
		Status:        agent.Status,
		LastSeenAt:    agent.LastSeenAt,
		PolicyId:      policyID,
		PolicyVersion: policyVersion,
		IgnoredAt:     ignoredAt,
		RuntimeState:  openAPIAgentRuntimeReport(agent.RuntimeState),
	}
}

func controlAgentRuntimeStateFromOpenAPI(input *generated.AgentRuntimeReport) *control.AgentRuntimeState {
	if input == nil {
		return nil
	}
	state := &control.AgentRuntimeState{
		Mode:              stringFromPointer(input.Mode),
		OutsideRequest:    stringFromPointer(input.OutsideRequest),
		InstalledPolicyID: stringFromPointer(input.InstalledPolicyId),
		AgentLine:         stringFromPointer(input.AgentLine),
		JavaVersion:       stringFromPointer(input.JavaVersion),
		DaemonVersion:     stringFromPointer(input.DaemonVersion),
	}
	if input.InstalledPolicyVersion != nil {
		state.InstalledPolicyVersion = *input.InstalledPolicyVersion
	}
	if input.ControlWriteRefused != nil {
		v := *input.ControlWriteRefused
		state.ControlWriteRefused = &v
	}
	if input.HookMissesCount != nil {
		v := *input.HookMissesCount
		state.HookMissesCount = &v
	}
	if input.HookMissesSuppressed != nil {
		v := *input.HookMissesSuppressed
		state.HookMissesSuppressed = &v
	}
	return state
}

// openAPIAgentRuntimeState is the state the console shows; the installed
// policy is the agent's own member, with its name.
func openAPIAgentRuntimeState(state *control.AgentRuntimeState) *generated.AgentRuntimeState {
	if state == nil {
		return nil
	}
	return &generated.AgentRuntimeState{
		Mode:                 nonZero(state.Mode),
		OutsideRequest:       nonZero(state.OutsideRequest),
		ControlWriteRefused:  state.ControlWriteRefused,
		HookMissesCount:      state.HookMissesCount,
		HookMissesSuppressed: state.HookMissesSuppressed,
		AgentLine:            nonZero(state.AgentLine),
		JavaVersion:          nonZero(state.JavaVersion),
		DaemonVersion:        nonZero(state.DaemonVersion),
	}
}

// openAPIAgentRuntimeReport is the state as the daemon sent it, which the
// agent contract answers back whole.
func openAPIAgentRuntimeReport(state *control.AgentRuntimeState) *generated.AgentRuntimeReport {
	if state == nil {
		return nil
	}
	return &generated.AgentRuntimeReport{
		Mode:                   nonZero(state.Mode),
		OutsideRequest:         nonZero(state.OutsideRequest),
		InstalledPolicyId:      nonZero(state.InstalledPolicyID),
		InstalledPolicyVersion: nonZero(state.InstalledPolicyVersion),
		ControlWriteRefused:    state.ControlWriteRefused,
		HookMissesCount:        state.HookMissesCount,
		HookMissesSuppressed:   state.HookMissesSuppressed,
		AgentLine:              nonZero(state.AgentLine),
		JavaVersion:            nonZero(state.JavaVersion),
		DaemonVersion:          nonZero(state.DaemonVersion),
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
			Type: kind, OutsideRequest: rule.OutsideRequest, UriSource: (*generated.RuleUriSource)(nonZero(rule.URISource)), When: when,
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

func controlSecurityEventFromOpenAPI(event generated.SecurityEventInput, eventType string) (control.SecurityEvent, error) {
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
	occurredAt, err := control.ReportedEventTime(event.OccurredAt)
	if err != nil {
		return control.SecurityEvent{}, err
	}
	output.OccurredAt = occurredAt
	if event.Attributes != nil {
		output.Attributes = copyStringAnyMap(*event.Attributes)
	}
	return output, nil
}

// openAPIIngestedEvent answers an agent's report with the event as stored,
// its severity as the agent reported it (the frozen agent contract).
func openAPIIngestedEvent(event control.SecurityEvent) generated.IngestedEvent {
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
	return generated.IngestedEvent{
		Id:            event.ID,
		Type:          generated.IngestedEventType(event.Type),
		ApplicationId: event.ApplicationID,
		EnvironmentId: event.EnvironmentID,
		AgentId:       event.AgentID,
		PolicyId:      policyID,
		PolicyVersion: policyVersion,
		Hook:          hook,
		Algorithm:     algorithm,
		Severity:      event.ReportedSeverity,
		Message:       event.Message,
		OccurredAt:    event.OccurredAt.Time(),
		Attributes:    attributes,
		DeletedAt:     event.DeletedAt,
	}
}

func controlDependencyFromOpenAPI(dependency generated.DependencyInput) control.Dependency {
	output := control.Dependency{
		ApplicationID: dependency.ApplicationId,
		Name:          dependency.Name,
	}
	if dependency.AgentId != nil {
		output.AgentID = *dependency.AgentId
	}
	if dependency.Version != nil {
		output.Version = *dependency.Version
	}
	if dependency.Ecosystem != nil {
		output.Ecosystem = *dependency.Ecosystem
	}
	if dependency.PackagePath != nil {
		output.PackagePath = *dependency.PackagePath
	}
	if dependency.Licenses != nil {
		output.Licenses = append([]string(nil), (*dependency.Licenses)...)
	}
	if dependency.Vulnerabilities != nil {
		output.Vulnerabilities = controlDependencyVulnerabilitiesFromOpenAPI(*dependency.Vulnerabilities)
	}
	if dependency.ObservedAt != nil {
		output.ObservedAt = *dependency.ObservedAt
	}
	return output
}

func openAPIReportedDependency(dependency control.Dependency) generated.ReportedDependency {
	licenses := append([]string(nil), dependency.Licenses...)
	packagePath := dependency.PackagePath
	vulnerabilities := openAPIDependencyVulnerabilities(dependency.Vulnerabilities)
	output := generated.ReportedDependency{
		Id:            dependency.ID,
		ApplicationId: dependency.ApplicationID,
		AgentId:       dependency.AgentID,
		Name:          dependency.Name,
		Version:       dependency.Version,
		Ecosystem:     dependency.Ecosystem,
		ObservedAt:    dependency.ObservedAt,
	}
	if dependency.PackagePath != "" {
		output.PackagePath = &packagePath
	}
	if dependency.Licenses != nil {
		output.Licenses = &licenses
	}
	if dependency.Vulnerabilities != nil {
		output.Vulnerabilities = &vulnerabilities
	}
	return output
}

func controlDependencyVulnerabilitiesFromOpenAPI(vulnerabilities []generated.DependencyVulnerability) []control.DependencyVulnerability {
	result := make([]control.DependencyVulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		output := control.DependencyVulnerability{
			ID:       vulnerability.Id,
			Severity: string(vulnerability.Severity),
		}
		if vulnerability.Cvss != nil {
			output.CVSS = *vulnerability.Cvss
		}
		if vulnerability.KnownExploited != nil {
			output.KnownExploited = *vulnerability.KnownExploited
		}
		if vulnerability.FixedVersion != nil {
			output.FixedVersion = *vulnerability.FixedVersion
		}
		result = append(result, output)
	}
	return result
}

func openAPIDependencyVulnerabilities(vulnerabilities []control.DependencyVulnerability) []generated.DependencyVulnerability {
	result := make([]generated.DependencyVulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		output := generated.DependencyVulnerability{
			Id:       vulnerability.ID,
			Severity: generated.DependencyVulnerabilitySeverity(vulnerability.Severity),
		}
		if vulnerability.CVSS != 0 {
			cvss := vulnerability.CVSS
			output.Cvss = &cvss
		}
		if vulnerability.KnownExploited {
			knownExploited := vulnerability.KnownExploited
			output.KnownExploited = &knownExploited
		}
		if vulnerability.FixedVersion != "" {
			fixedVersion := vulnerability.FixedVersion
			output.FixedVersion = &fixedVersion
		}
		result = append(result, output)
	}
	return result
}

func controlBaselineFindingFromOpenAPI(finding generated.BaselineFindingInput) control.BaselineFinding {
	output := control.BaselineFinding{
		ApplicationID: finding.ApplicationId,
		EnvironmentID: finding.EnvironmentId,
		AgentID:       finding.AgentId,
		CheckID:       finding.CheckId,
		Title:         finding.Title,
		Severity:      string(finding.Severity),
		Status:        string(finding.Status),
	}
	if finding.Category != nil {
		output.Category = *finding.Category
	}
	if finding.Resource != nil {
		output.Resource = *finding.Resource
	}
	if finding.Remediation != nil {
		output.Remediation = *finding.Remediation
	}
	if finding.Attributes != nil {
		output.Attributes = copyStringAnyMap(*finding.Attributes)
	}
	if finding.ObservedAt != nil {
		output.ObservedAt = *finding.ObservedAt
	}
	return output
}

func openAPIReportedBaselineFinding(finding control.BaselineFinding) generated.ReportedBaselineFinding {
	var remediation *string
	if finding.Remediation != "" {
		remediation = &finding.Remediation
	}
	var attributes *map[string]interface{}
	if finding.Attributes != nil {
		copied := copyStringAnyMap(finding.Attributes)
		attributes = &copied
	}
	return generated.ReportedBaselineFinding{
		Id:            finding.ID,
		ApplicationId: finding.ApplicationID,
		EnvironmentId: finding.EnvironmentID,
		AgentId:       finding.AgentID,
		CheckId:       finding.CheckID,
		Title:         finding.Title,
		Category:      finding.Category,
		Severity:      generated.ReportedBaselineFindingSeverity(finding.Severity),
		Status:        generated.ReportedBaselineFindingStatus(finding.Status),
		Resource:      finding.Resource,
		Remediation:   remediation,
		Attributes:    attributes,
		ObservedAt:    finding.ObservedAt,
	}
}
