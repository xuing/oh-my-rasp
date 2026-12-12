package control

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

func (s *MemoryStore) ListPolicies(_ context.Context) ([]PolicySet, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	policies := make([]PolicySet, 0, len(s.policies))
	for _, policy := range s.policies {
		policies = append(policies, policy)
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Name < policies[j].Name })
	return policies, nil
}

func (s *MemoryStore) CreatePolicy(_ context.Context, actorID string, input PolicySet) (PolicySet, error) {
	if strings.TrimSpace(input.Name) == "" {
		return PolicySet{}, fmt.Errorf("%w: policy name is required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if input.ApplicationID != "" {
		if _, ok := s.applications[input.ApplicationID]; !ok {
			return PolicySet{}, ErrNotFound
		}
	}
	input.ID = newID("pol")
	input.CreatedAt = s.now()
	input.Versions = []PolicyVersion{}
	s.policies[input.ID] = input
	s.audit(actorID, "policy.create", input.ID, map[string]any{"name": input.Name})
	return input, nil
}

func (s *MemoryStore) AddPolicyVersion(_ context.Context, actorID string, policyID string, rules []Rule) (PolicySet, error) {
	validation := s.ValidateRules(context.Background(), rules)
	if !validation.Valid {
		return PolicySet{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(validation.Errors, "; "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.policies[policyID]
	if !ok {
		return PolicySet{}, ErrNotFound
	}
	EnsureRuleIDs(rules)
	version := PolicyVersion{
		Version:   len(policy.Versions) + 1,
		Status:    "draft",
		Rules:     rules,
		CreatedAt: s.now(),
	}
	policy.Versions = append(policy.Versions, version)
	s.policies[policyID] = policy
	s.audit(actorID, "policy.version.create", policyID, map[string]any{"version": version.Version})
	return policy, nil
}

func (s *MemoryStore) UpdatePolicyVersionRules(_ context.Context, actorID string, policyID string, version int, rules []Rule) (PolicySet, error) {
	if version <= 0 {
		return PolicySet{}, fmt.Errorf("%w: policy version must be positive", ErrInvalid)
	}
	validation := s.ValidateRules(context.Background(), rules)
	if !validation.Valid {
		return PolicySet{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(validation.Errors, "; "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.policies[policyID]
	if !ok {
		return PolicySet{}, ErrNotFound
	}
	for i := range policy.Versions {
		if policy.Versions[i].Version != version {
			continue
		}
		if policy.Versions[i].Status != "draft" {
			return PolicySet{}, fmt.Errorf("%w: only draft policy versions can be edited", ErrInvalid)
		}
		EnsureRuleIDs(rules)
		policy.Versions[i].Rules = rules
		s.policies[policyID] = policy
		s.audit(actorID, "policy.version.update", policyID, map[string]any{"version": version, "rule_count": len(rules)})
		return policy, nil
	}
	return PolicySet{}, ErrNotFound
}

func (s *MemoryStore) RestoreDefaultPolicy(_ context.Context, actorID string, policyID string) (PolicySet, error) {
	rules := DefaultPolicyRules()
	validation := ValidateRules(rules)
	if !validation.Valid {
		return PolicySet{}, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(validation.Errors, "; "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.policies[policyID]
	if !ok {
		return PolicySet{}, ErrNotFound
	}
	EnsureRuleIDs(rules)
	version := PolicyVersion{
		Version:   len(policy.Versions) + 1,
		Status:    "draft",
		Rules:     rules,
		CreatedAt: s.now(),
	}
	policy.Versions = append(policy.Versions, version)
	s.policies[policyID] = policy
	s.audit(actorID, "policy.restore_default", policyID, map[string]any{"version": version.Version, "rule_count": len(rules)})
	return policy, nil
}

func (s *MemoryStore) ValidateRules(_ context.Context, rules []Rule) RuleValidation {
	return ValidateRules(rules)
}

func (s *MemoryStore) TestRule(_ context.Context, rule Rule, event SecurityEvent) RuleTestResult {
	return TestRule(rule, event)
}

// CheckUnverifiedURISources keeps target-dependent rules in draft when the target JVMs
// have supplied no container URI capability receipt. A daemon heartbeat currently supplies
// daemon-wide state and cannot establish support in every JVM receiving that control file.
func CheckUnverifiedURISources(rules []Rule) error {
	var missing []string
	for i, rule := range rules {
		if rule.URISource == "container" {
			missing = append(missing, fmt.Sprintf("rules[%d] %q", i, rule.ID))
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("%w: target JVM container URI capability is unverified for %s", ErrInvalid, strings.Join(missing, ", "))
	}
	return nil
}

func (s *MemoryStore) RolloutPolicy(_ context.Context, actorID string, policyID string, rollout PolicyRollout) (PolicySet, error) {
	if rollout.CanaryPercent < 0 || rollout.CanaryPercent > 100 {
		return PolicySet{}, fmt.Errorf("%w: canary percent must be between 0 and 100", ErrInvalid)
	}
	targetStatus := "active"
	if rollout.CanaryPercent < 100 {
		targetStatus = "canary"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.policies[policyID]
	if !ok {
		return PolicySet{}, ErrNotFound
	}
	if err := s.validatePolicyRolloutScope(&rollout); err != nil {
		return PolicySet{}, err
	}
	if policy.ApplicationID != "" && policy.ApplicationID != rollout.ApplicationID {
		return PolicySet{}, ErrForbidden
	}
	for i := range policy.Versions {
		if policy.Versions[i].Version == rollout.Version {
			if err := CheckUnverifiedURISources(policy.Versions[i].Rules); err != nil {
				return PolicySet{}, err
			}
			for j := range policy.Versions {
				if j != i && (policy.Versions[j].Status == "active" || policy.Versions[j].Status == "canary") {
					policy.Versions[j].Status = "rolled_back"
				}
			}
			policy.Versions[i].Status = targetStatus
			policy.Versions[i].CanaryPercent = rollout.CanaryPercent
			policy.Versions[i].PublishedAt = s.now()
			active := policy.Versions[i]
			policy.Active = &active
			s.policies[policyID] = policy
			s.setPolicyAssignmentDefault(policyID, rollout)
			for id, agent := range s.agents {
				if !s.policyRolloutMatchesAgent(agent, rollout) {
					continue
				}
				agent.PolicyID = policyID
				agent.PolicyVersion = rollout.Version
				s.agents[id] = agent
			}
			s.audit(actorID, "policy.rollout", policyID, policyRolloutAuditDetails(rollout))
			return policy, nil
		}
	}
	return PolicySet{}, ErrNotFound
}

func (s *MemoryStore) validatePolicyRolloutScope(rollout *PolicyRollout) error {
	if rollout.EnvironmentID != "" {
		env, ok := s.environments[rollout.EnvironmentID]
		if !ok {
			return ErrNotFound
		}
		if rollout.ApplicationID != "" && rollout.ApplicationID != env.ApplicationID {
			return fmt.Errorf("%w: rollout environment does not belong to application", ErrInvalid)
		}
		rollout.ApplicationID = env.ApplicationID
	}
	if rollout.ApplicationID != "" {
		if _, ok := s.applications[rollout.ApplicationID]; !ok {
			return ErrNotFound
		}
	}
	return nil
}

func (s *MemoryStore) setPolicyAssignmentDefault(policyID string, rollout PolicyRollout) {
	if rollout.EnvironmentID != "" {
		env := s.environments[rollout.EnvironmentID]
		env.PolicyID = policyID
		env.PolicyVersion = rollout.Version
		s.environments[rollout.EnvironmentID] = env
		return
	}
	if rollout.ApplicationID != "" {
		app := s.applications[rollout.ApplicationID]
		app.PolicyID = policyID
		app.PolicyVersion = rollout.Version
		s.applications[rollout.ApplicationID] = app
		return
	}
	s.organization.PolicyID = policyID
	s.organization.PolicyVersion = rollout.Version
}

func (s *MemoryStore) policyRolloutMatchesAgent(agent Agent, rollout PolicyRollout) bool {
	if rollout.EnvironmentID != "" {
		return agent.EnvironmentID == rollout.EnvironmentID
	}
	if rollout.ApplicationID != "" {
		return agent.ApplicationID == rollout.ApplicationID
	}
	// Organization-wide rollout only updates agents in this organization that do
	// not have a more specific application- or environment-level policy override.
	app, ok := s.applications[agent.ApplicationID]
	if !ok {
		return false
	}
	if app.PolicyID != "" && app.PolicyVersion > 0 {
		return false
	}
	if env, ok := s.environments[agent.EnvironmentID]; ok && env.PolicyID != "" && env.PolicyVersion > 0 {
		return false
	}
	return true
}

func policyRolloutAuditDetails(rollout PolicyRollout) map[string]any {
	details := map[string]any{"version": rollout.Version, "canary_percent": rollout.CanaryPercent}
	if rollout.ApplicationID != "" {
		details["application_id"] = rollout.ApplicationID
	}
	if rollout.EnvironmentID != "" {
		details["environment_id"] = rollout.EnvironmentID
	}
	return details
}

func (s *MemoryStore) RollbackPolicy(_ context.Context, actorID string, policyID string) (PolicySet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.policies[policyID]
	if !ok {
		return PolicySet{}, ErrNotFound
	}
	if policy.Active == nil || len(policy.Versions) == 0 {
		return PolicySet{}, ErrNotFound
	}
	targetIndex := -1
	for i := len(policy.Versions) - 1; i >= 0; i-- {
		if policy.Versions[i].Version < policy.Active.Version {
			targetIndex = i
			break
		}
	}
	if targetIndex == -1 {
		return PolicySet{}, ErrNotFound
	}
	if err := CheckUnverifiedURISources(policy.Versions[targetIndex].Rules); err != nil {
		return PolicySet{}, err
	}
	for i := range policy.Versions {
		if policy.Versions[i].Status == "active" || policy.Versions[i].Status == "canary" {
			policy.Versions[i].Status = "rolled_back"
		}
	}
	policy.Versions[targetIndex].Status = "active"
	policy.Versions[targetIndex].CanaryPercent = 100
	policy.Versions[targetIndex].PublishedAt = s.now()
	active := policy.Versions[targetIndex]
	policy.Active = &active
	s.policies[policyID] = policy
	for id, app := range s.applications {
		if app.PolicyID == policyID {
			app.PolicyVersion = active.Version
			s.applications[id] = app
		}
	}
	for id, env := range s.environments {
		if env.PolicyID == policyID {
			env.PolicyVersion = active.Version
			s.environments[id] = env
		}
	}
	if s.organization.PolicyID == policyID {
		s.organization.PolicyVersion = active.Version
	}
	for id, agent := range s.agents {
		if agent.PolicyID != policyID {
			continue
		}
		agent.PolicyVersion = active.Version
		s.agents[id] = agent
	}
	s.audit(actorID, "policy.rollback", policyID, map[string]any{"version": active.Version})
	return policy, nil
}
