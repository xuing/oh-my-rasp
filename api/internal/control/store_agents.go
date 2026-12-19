package control

import (
	"cmp"
	"context"
	"maps"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func (s *MemoryStore) WithAgentOfflineTTL(ttl time.Duration) *MemoryStore {
	if ttl > 0 {
		s.mu.Lock()
		s.agentOfflineTTL = ttl
		s.mu.Unlock()
	}
	return s
}

func (s *MemoryStore) ListAgents(_ context.Context, query AgentQuery) (AgentPage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agents := make([]Agent, 0, len(s.agents))
	for _, agent := range s.agents {
		if _, ok := s.applications[agent.ApplicationID]; ok {
			agents = append(agents, agent)
		}
	}
	return s.agentFleet().Page(agents, s.currentAssignments(), query)
}

func (s *MemoryStore) FleetHealth(ctx context.Context, query AgentQuery) (FleetHealth, error) {
	query.Limit, query.Offset = 0, 0
	page, err := s.ListAgents(ctx, query)
	if err != nil {
		return FleetHealth{}, err
	}
	return SummarizeFleet(page.Items), nil
}

func (s *MemoryStore) AgentStatusGroups(_ context.Context, scope tenancy.Scope) ([]AgentStatusGroup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fleet := s.agentFleet()
	groups := map[[3]string]*AgentStatusGroup{}
	for _, agent := range s.agents {
		if _, live := s.applications[agent.ApplicationID]; !live || !scope.Allows(agent.ApplicationID) {
			continue
		}
		status := AgentStatus(agent.Status, AgentConnectivity(agent.Status, agent.LastSeenAt, fleet.Now, fleet.OfflineTTL))
		key := [3]string{agent.ApplicationID, agent.EnvironmentID, status}
		if groups[key] == nil {
			groups[key] = &AgentStatusGroup{ApplicationID: agent.ApplicationID, EnvironmentID: agent.EnvironmentID, Status: status}
		}
		groups[key].Agents++
		if agent.LastSeenAt.After(groups[key].LastSeenAt) {
			groups[key].LastSeenAt = agent.LastSeenAt
		}
	}
	result := make([]AgentStatusGroup, 0, len(groups))
	for _, group := range groups {
		result = append(result, *group)
	}
	return result, nil
}

func (s *MemoryStore) GetAgent(_ context.Context, agentID string) (AgentView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agent, ok := s.liveAgent(agentID)
	if !ok {
		return AgentView{}, ErrNotFound
	}
	return s.agentView(s.agentFleet(), s.currentAssignments(), agent)
}

// UpdateAgent resolves the changed agent before it stores the change or its
// audit, so an inconsistent assignment leaves both unwritten, as the
// database's rollback does.
func (s *MemoryStore) UpdateAgent(_ context.Context, actorID string, agentID string, patch AgentPatch) (AgentView, error) {
	patch = patch.Normalized()
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.liveAgent(agentID)
	if !ok {
		return AgentView{}, ErrNotFound
	}
	details := map[string]any{}
	if patch.Alias != nil {
		agent.Alias = *patch.Alias
		details["alias"] = agent.Alias
	}
	if patch.Ignored != nil {
		switch {
		case !*patch.Ignored:
			agent.IgnoredAt = time.Time{}
		case agent.IgnoredAt.IsZero():
			agent.IgnoredAt = s.now().UTC()
		}
		details["ignored"] = *patch.Ignored
	}
	view, err := s.agentView(s.agentFleet(), s.currentAssignments(), agent)
	if err != nil {
		return AgentView{}, err
	}
	s.agents[agentID] = agent
	s.audit(actorID, "agent.update", agentID, details)
	return view, nil
}

// DeleteAgents deletes the agents that exist and reports their ids.
func (s *MemoryStore) DeleteAgents(_ context.Context, actorID string, agentIDs []string) (AgentBatchOperationReport, error) {
	ids := NormalizeAgentIDs(agentIDs)
	if len(ids) == 0 {
		return AgentBatchOperationReport{}, InvalidField("/ids", FieldTooShort, "must name at least one agent")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := s.liveAgent(id); !ok {
			continue
		}
		delete(s.agents, id)
		s.forgetAgentInventory(id)
		deleted = append(deleted, id)
		// What the database does to rows that name the agent: dependencies stay
		// without it, its baseline findings go.
		for key, dependency := range s.dependencies {
			if dependency.AgentID == id {
				dependency.AgentID = ""
				s.dependencies[key] = dependency
			}
		}
		maps.DeleteFunc(s.baselineFindings, func(_ string, finding BaselineFinding) bool { return finding.AgentID == id })
	}
	if len(deleted) > 0 {
		s.audit(actorID, "agent.delete", "agents", map[string]any{"ids": deleted, "count": len(deleted)})
	}
	return AgentBatchOperationReport{IDs: deleted, Count: len(deleted)}, nil
}

// liveAgent returns an agent whose application has not been deleted.
func (s *MemoryStore) liveAgent(agentID string) (Agent, bool) {
	agent, ok := s.agents[agentID]
	if !ok {
		return Agent{}, false
	}
	if _, ok := s.applications[agent.ApplicationID]; !ok {
		return Agent{}, false
	}
	return agent, true
}

// placed is liveAgent for the paths that act for the agent: an agent whose
// environment is not one of its application's has no placement to act on.
func (s *MemoryStore) placed(agentID string) (Agent, error) {
	agent, ok := s.liveAgent(agentID)
	if !ok {
		return Agent{}, ErrAgentNotFound
	}
	return agent, s.checkPlacement(agent)
}

func (s *MemoryStore) checkPlacement(agent Agent) error {
	if env, ok := s.environments[agent.EnvironmentID]; !ok || env.ApplicationID != agent.ApplicationID {
		return ErrInconsistentPlacement
	}
	return nil
}

func (s *MemoryStore) agentFleet() AgentFleet {
	return AgentFleet{Now: s.now().UTC(), OfflineTTL: s.agentOfflineTTL, MinimumVersion: MinimumAgentVersion(s.settings[AgentMinimumVersionKey])}
}

func (s *MemoryStore) agentView(fleet AgentFleet, current Assignments, agent Agent) (AgentView, error) {
	effective, err := current.Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID)
	if err != nil {
		return AgentView{}, err
	}
	agent.Effective = effective
	agent.RuntimeState = agent.RuntimeState.Clone()
	return fleet.View(agent), nil
}

// RegisteredAgent is the agent a registration stores, in every store: the
// members the registration states (environment, host name, runtime, version)
// and what the server owns. Nothing else of the caller's value is kept, its
// runtime state pointer least of all.
func RegisteredAgent(appID string, input Agent, registeredAt time.Time) Agent {
	return Agent{
		ID: newID("agt"), ApplicationID: appID, EnvironmentID: input.EnvironmentID,
		Hostname: input.Hostname, Version: input.Version, Runtime: cmp.Or(strings.TrimSpace(input.Runtime), DefaultAgentRuntime),
		Status: "online", LastSeenAt: registeredAt, RegisteredAt: registeredAt,
	}
}

// ValidateAgentRegistration checks what a registration must name before a
// store looks anything up. An environment that does not exist is not
// invalid input; the store answers ErrNotFound for it.
func ValidateAgentRegistration(input Agent) error {
	if strings.TrimSpace(input.EnvironmentID) == "" {
		return InvalidField("/environment_id", FieldRequired, "is required")
	}
	return nil
}

func (s *MemoryStore) RegisterAgent(_ context.Context, appID string, appSecret string, input Agent) (Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if app, ok := s.applications[appID]; !ok || app.Secret != appSecret {
		return Agent{}, ErrUnauthorized
	}
	if err := ValidateAgentRegistration(input); err != nil {
		return Agent{}, err
	}
	env, ok := s.environments[input.EnvironmentID]
	if !ok || env.ApplicationID != appID {
		return Agent{}, ErrNotFound
	}
	agent := RegisteredAgent(appID, input, s.now())
	effective, err := s.currentAssignments().Resolve(agent.ID, appID, env.ID)
	if err != nil {
		return Agent{}, err
	}
	s.agents[agent.ID] = agent
	agent.Effective = effective
	s.audit("agent", "agent.register", agent.ID, map[string]any{"application_id": appID, "version": agent.Version})
	return agent, nil
}

func (s *MemoryStore) AuthorizeAgent(_ context.Context, appID string, appSecret string, environmentID string, agentID string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	app, ok := s.applications[appID]
	if !ok || app.Secret != appSecret {
		return ErrUnauthorized
	}
	if environmentID != "" {
		env, ok := s.environments[environmentID]
		if !ok {
			return ErrUnauthorized
		}
		if env.ApplicationID != appID {
			return ErrUnauthorized
		}
	}
	if agentID != "" {
		agent, ok := s.agents[agentID]
		if !ok {
			return ErrAgentNotFound
		}
		if agent.ApplicationID != appID {
			return ErrUnauthorized
		}
		if environmentID != "" && agent.EnvironmentID != environmentID {
			return ErrUnauthorized
		}
		return s.checkPlacement(agent)
	}
	return nil
}

func (s *MemoryStore) HeartbeatAgent(_ context.Context, agentID string, status string, runtimeState ...*AgentRuntimeState) (Agent, error) {
	status, err := CheckReportedStatus(status)
	if err != nil {
		return Agent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, err := s.placed(agentID)
	if err != nil {
		return Agent{}, err
	}
	agent.Status = status
	// Reports carry nothing the server could order them by but the order they
	// arrive in, which the lock fixes, so the latest arrival replaces status and
	// state whole. Only the timestamp is held back, so that a clock that steps
	// back cannot make an agent that just reported look as if it stopped.
	agent.LastSeenAt = latest(agent.LastSeenAt, s.now())
	if len(runtimeState) > 0 && runtimeState[0] != nil {
		agent.RuntimeState = runtimeState[0].Normalized()
	}
	s.agents[agentID] = agent
	agent.RuntimeState = agent.RuntimeState.Clone()
	agent.Effective, err = s.currentAssignments().Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID)
	return agent, err
}

func (s *MemoryStore) GetAgentPolicy(_ context.Context, agentID string) (AgentPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agent, err := s.placed(agentID)
	if err != nil {
		return AgentPolicy{}, err
	}
	document := AgentPolicy{Config: s.resolveApplicationConfigLocked(agent.ApplicationID, agent.EnvironmentID)}
	effective, err := s.currentAssignments().Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID)
	if err != nil || effective == nil {
		return document, err
	}
	version, ok := s.storedVersion(effective.PolicyID, effective.Version)
	if !ok {
		return AgentPolicy{}, ErrInconsistentAssignment
	}
	document.PolicyID, document.Version, document.AssignedAt = effective.PolicyID, effective.Version, effective.AssignedAt
	document.Rules, document.CreatedAt = CloneRules(version.Rules), version.CreatedAt
	return document, nil
}

// latest is the later of two instants.
func latest(a time.Time, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func NormalizeAgentIDs(ids []string) []string { return normalizedIDs(ids) }

func normalizedIDs(ids []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		result = append(result, id)
	}
	return result
}
