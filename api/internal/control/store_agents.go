package control

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

func (s *MemoryStore) WithAgentOfflineTTL(ttl time.Duration) *MemoryStore {
	if ttl > 0 {
		s.mu.Lock()
		s.agentOfflineTTL = ttl
		s.mu.Unlock()
	}
	return s
}

func EffectiveAgentStatus(status string, lastSeenAt time.Time, now time.Time, offlineTTL time.Duration) string {
	if offlineTTL <= 0 {
		offlineTTL = DefaultAgentOfflineTTL
	}
	normalized := strings.ToLower(strings.TrimSpace(status))
	if normalized != "online" {
		if normalized == "" {
			return "offline"
		}
		return normalized
	}
	cutoff := now.UTC().Add(-offlineTTL)
	if lastSeenAt.IsZero() || lastSeenAt.UTC().Before(cutoff) {
		return "offline"
	}
	return "online"
}

func (s *MemoryStore) ListAgents(_ context.Context, queries ...AgentQuery) ([]Agent, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now().UTC()
	agents := make([]Agent, 0, len(s.agents))
	for _, agent := range s.agents {
		if !query.Scope.Matches(agent.ApplicationID, query.ApplicationID) {
			continue
		}
		if query.EnvironmentID != "" && agent.EnvironmentID != query.EnvironmentID {
			continue
		}
		agent.Status = EffectiveAgentStatus(agent.Status, agent.LastSeenAt, now, s.agentOfflineTTL)
		agent.RuntimeState = agent.RuntimeState.Clone()
		agents = append(agents, agent)
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].LastSeenAt.After(agents[j].LastSeenAt) })
	return agents, nil
}

func (s *MemoryStore) UpdateAgentAlias(_ context.Context, actorID string, agentID string, alias string) (Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.agents[agentID]
	if !ok {
		return Agent{}, ErrNotFound
	}
	agent.Alias = strings.TrimSpace(alias)
	s.agents[agentID] = agent
	s.audit(actorID, "agent.alias.update", agentID, map[string]any{"alias": agent.Alias})
	return agent, nil
}

func (s *MemoryStore) SetAgentIgnored(_ context.Context, actorID string, agentID string, ignored bool) (Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.agents[agentID]
	if !ok {
		return Agent{}, ErrNotFound
	}
	if ignored {
		agent.IgnoredAt = s.now().UTC()
	} else {
		agent.IgnoredAt = time.Time{}
	}
	s.agents[agentID] = agent
	s.audit(actorID, "agent.ignore.update", agentID, map[string]any{"ignored": ignored})
	return agent, nil
}

func (s *MemoryStore) DeleteAgents(_ context.Context, actorID string, agentIDs []string) (AgentBatchOperationReport, error) {
	ids := NormalizeAgentIDs(agentIDs)
	if len(ids) == 0 {
		return AgentBatchOperationReport{}, fmt.Errorf("%w: agent ids are required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := s.agents[id]; !ok {
			continue
		}
		delete(s.agents, id)
		s.forgetAgentInventory(id)
		deleted = append(deleted, id)
	}
	if len(deleted) == 0 {
		return AgentBatchOperationReport{}, ErrNotFound
	}
	s.audit(actorID, "agent.delete", "agents", map[string]any{"ids": deleted, "count": len(deleted)})
	return AgentBatchOperationReport{IDs: deleted, Count: len(deleted)}, nil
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
	app, ok := s.applications[appID]
	if !ok || app.Secret != appSecret {
		return Agent{}, ErrUnauthorized
	}
	if err := ValidateAgentRegistration(input); err != nil {
		return Agent{}, err
	}
	env, ok := s.environments[input.EnvironmentID]
	if !ok || env.ApplicationID != appID {
		return Agent{}, ErrNotFound
	}
	if env.PolicyID != "" && env.PolicyVersion > 0 {
		input.PolicyID = env.PolicyID
		input.PolicyVersion = env.PolicyVersion
	} else if app.PolicyID != "" && app.PolicyVersion > 0 {
		input.PolicyID = app.PolicyID
		input.PolicyVersion = app.PolicyVersion
	} else if s.organization.PolicyID != "" && s.organization.PolicyVersion > 0 {
		input.PolicyID = s.organization.PolicyID
		input.PolicyVersion = s.organization.PolicyVersion
	}
	if strings.TrimSpace(input.Runtime) == "" {
		input.Runtime = "java"
	}
	input.ID = newID("agt")
	input.ApplicationID = appID
	input.Status = "online"
	input.LastSeenAt = s.now()
	s.agents[input.ID] = input
	s.audit("agent", "agent.register", input.ID, map[string]any{"application_id": appID, "version": input.Version})
	return input, nil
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
	}
	return nil
}

func (s *MemoryStore) HeartbeatAgent(_ context.Context, agentID string, status string, runtimeState ...*AgentRuntimeState) (Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent, ok := s.agents[agentID]
	if !ok {
		return Agent{}, ErrAgentNotFound
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = "online"
	}
	agent.Status = status
	agent.LastSeenAt = s.now()
	if len(runtimeState) > 0 && runtimeState[0] != nil {
		agent.RuntimeState = runtimeState[0].Clone()
	}
	s.agents[agentID] = agent
	agent.RuntimeState = agent.RuntimeState.Clone()
	return agent, nil
}

func (s *MemoryStore) GetAgentPolicy(_ context.Context, agentID string) (PolicyVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	agent, ok := s.agents[agentID]
	if !ok {
		return PolicyVersion{}, ErrNotFound
	}
	policyID := agent.PolicyID
	policyVersion := agent.PolicyVersion
	if policyID == "" && s.organization.PolicyID != "" {
		policyID = s.organization.PolicyID
		policyVersion = s.organization.PolicyVersion
	}
	if policyID != "" {
		policy := s.policies[policyID]
		for _, version := range policy.Versions {
			if version.Version == policyVersion {
				config := s.resolveApplicationConfigLocked(agent.ApplicationID, agent.EnvironmentID)
				version.Config = &config
				return version, nil
			}
		}
		if policy.Active != nil {
			version := *policy.Active
			config := s.resolveApplicationConfigLocked(agent.ApplicationID, agent.EnvironmentID)
			version.Config = &config
			return version, nil
		}
	}
	config := s.resolveApplicationConfigLocked(agent.ApplicationID, agent.EnvironmentID)
	return PolicyVersion{Version: 0, Status: "empty", Rules: []Rule{}, Config: &config}, nil
}

func NormalizeAgentQuery(query AgentQuery) AgentQuery {
	query.ApplicationID = strings.TrimSpace(query.ApplicationID)
	query.EnvironmentID = strings.TrimSpace(query.EnvironmentID)
	return query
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
