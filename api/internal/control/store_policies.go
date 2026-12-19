package control

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// policyState is the memory store's policies and every assignment change.
// Its zero value holds none.
type policyState struct {
	policies           []*memoryPolicy
	assignments        []PolicyAssignment // oldest first; refs and scopes hold ids only
	assignmentRevision int64
}

type memoryPolicy struct {
	PolicySummary
	versions []memoryVersion // oldest first
}

type memoryVersion struct {
	PolicyVersion
	digest string
}

func (s *MemoryStore) ListPolicies(_ context.Context, query PolicyQuery) ([]PolicySummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	counts := s.currentAssignments().UseCounts(query.Scope)
	summaries := []PolicySummary{}
	for _, policy := range s.policies {
		if !s.policyLive(policy) || !query.Visible(policy.ApplicationID) || (policy.ArchivedAt != nil) != query.Archived {
			continue
		}
		summary := s.policySummary(policy)
		summary.AssignmentCount = counts[policy.ID]
		summaries = append(summaries, summary)
	}
	slices.SortFunc(summaries, func(x, y PolicySummary) int {
		return cmp.Or(cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)), cmp.Compare(x.ID, y.ID))
	})
	return summaries, nil
}

func (s *MemoryStore) GetPolicy(_ context.Context, policyID string) (Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	policy, ok := s.livePolicy(policyID)
	if !ok {
		return Policy{}, ErrNotFound
	}
	return s.policyDetail(policy), nil
}

func (s *MemoryStore) CreatePolicy(_ context.Context, actorID string, draft PolicyDraft) (Policy, error) {
	draft, err := NormalizePolicyDraft(draft)
	if err != nil {
		return Policy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.applications[draft.ApplicationID]; draft.ApplicationID != "" && !ok {
		return Policy{}, InvalidField("/application_id", FieldNotFound, "does not name an application")
	}
	if s.policyNamed(draft.Name, "") {
		return Policy{}, ErrPolicyNameTaken
	}
	now := s.now()
	policy := &memoryPolicy{PolicySummary: PolicySummary{ID: newID("pol"), Name: draft.Name, Description: draft.Description, ApplicationID: draft.ApplicationID, CreatedAt: now, UpdatedAt: now}}
	if _, _, err := s.allocateVersion(actorID, policy, draft.Rules, draft.Note); err != nil {
		return Policy{}, err
	}
	s.policies = append(s.policies, policy)
	s.audit(actorID, "policy.create", policy.ID, map[string]any{"name": policy.Name, "application_id": policy.ApplicationID})
	return s.policyDetail(policy), nil
}

func (s *MemoryStore) UpdatePolicy(_ context.Context, actorID string, policyID string, patch PolicyPatch) (Policy, error) {
	patch, err := NormalizePolicyPatch(patch)
	if err != nil {
		return Policy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.livePolicy(policyID)
	if !ok {
		return Policy{}, ErrNotFound
	}
	if patch.Name != nil && s.policyNamed(*patch.Name, policy.ID) {
		return Policy{}, ErrPolicyNameTaken
	}
	if patch.Archived != nil && *patch.Archived && len(s.currentAssignments().UsedBy(policy.ID, nil)) > 0 {
		return Policy{}, ErrPolicyInUse
	}
	now := s.now()
	if patch.Archived != nil && *patch.Archived && policy.ArchivedAt == nil {
		s.assignmentRevision++
	}
	details := ApplyPolicyPatch(&policy.PolicySummary, patch, now)
	policy.UpdatedAt = now
	s.audit(actorID, "policy.update", policy.ID, details)
	return s.policyDetail(policy), nil
}

func (s *MemoryStore) CreatePolicyVersion(_ context.Context, actorID string, policyID string, rules []Rule, note string) (PolicyVersion, bool, error) {
	note, err := NormalizeVersionNote(note)
	if err != nil {
		return PolicyVersion{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.livePolicy(policyID)
	if !ok {
		return PolicyVersion{}, false, ErrNotFound
	}
	return s.allocateVersion(actorID, policy, rules, note)
}

func (s *MemoryStore) RestorePolicyDefaults(_ context.Context, actorID string, policyID string) (PolicyVersion, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy, ok := s.livePolicy(policyID)
	if !ok {
		return PolicyVersion{}, false, ErrNotFound
	}
	return s.allocateVersion(actorID, policy, DefaultPolicyRules(), RestoredDefaultsNote)
}

// allocateVersion returns the version of the policy that holds rules, made
// when none does. The caller holds the write lock: one allocation at a time
// serves version creation, policy creation and restoring defaults.
func (s *MemoryStore) allocateVersion(actorID string, policy *memoryPolicy, rules []Rule, note string) (PolicyVersion, bool, error) {
	if policy.ArchivedAt != nil {
		return PolicyVersion{}, false, ErrPolicyArchived
	}
	stored, digest, err := PrepareVersionRules(policy.ID, rules)
	if err != nil {
		return PolicyVersion{}, false, err
	}
	for i := len(policy.versions) - 1; i >= 0; i-- {
		if policy.versions[i].digest == digest {
			return s.policyVersion(policy.versions[i]), false, nil
		}
	}
	number, err := NextPolicyVersion(len(policy.versions))
	if err != nil {
		return PolicyVersion{}, false, err
	}
	author := s.actor(actorID)
	version := memoryVersion{digest: digest, PolicyVersion: PolicyVersion{
		PolicyID:             policy.ID,
		PolicyVersionSummary: PolicyVersionSummary{Version: number, RuleCount: len(stored), Note: note, CreatedBy: &author, CreatedAt: s.now()},
		Rules:                stored,
	}}
	policy.versions = append(policy.versions, version)
	policy.UpdatedAt = version.CreatedAt
	s.audit(actorID, "policy.version.create", policy.ID, map[string]any{"version": version.Version, "rule_count": version.RuleCount})
	return s.policyVersion(version), true, nil
}

func (s *MemoryStore) GetPolicyVersion(_ context.Context, policyID string, number int) (PolicyVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	policy, ok := s.livePolicy(policyID)
	if !ok || number < 1 || number > len(policy.versions) {
		return PolicyVersion{}, ErrNotFound
	}
	return s.policyVersion(policy.versions[number-1]), nil
}

func (s *MemoryStore) ListPolicyAssignments(_ context.Context, query AssignmentQuery) (AssignmentList, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := AssignmentList{Items: []PolicyAssignment{}, Revision: s.assignmentRevision}
	for _, row := range s.currentAssignments().VisibleTo(query.Scope) {
		if query.Matches(row) {
			list.Items = append(list.Items, row)
		}
	}
	return list, nil
}

func (s *MemoryStore) ListPolicyAssignmentHistory(_ context.Context, query AssignmentHistoryQuery) (AssignmentPage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.scopeView(query.Scope); !ok {
		return AssignmentPage{}, ErrNotFound
	}
	rows := []PolicyAssignment{}
	for i := len(s.assignments) - 1; i >= 0 && len(rows) <= query.Limit; i-- {
		row := s.assignments[i]
		if row.Scope.Key() == query.Scope.Key() && (query.Before == 0 || row.Revision < query.Before) {
			view, _ := s.assignmentView(row)
			rows = append(rows, view)
		}
	}
	return PageHistory(rows, query), nil
}

func (s *MemoryStore) PreviewPolicyAssignment(_ context.Context, draft AssignmentDraft) (AssignmentPreview, error) {
	if err := draft.Validate(); err != nil {
		return AssignmentPreview{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	facts, err := s.assignmentFacts(draft)
	if err != nil {
		return AssignmentPreview{}, err
	}
	facts.Inside = s.insideAssignments(draft.Scope)
	row, err := PlanAssignment(draft, facts)
	if err != nil {
		return AssignmentPreview{}, err
	}
	var decided DecidedAgents
	for _, agent := range s.agents {
		if _, live := s.liveAgent(agent.ID); !live || !agent.IgnoredAt.IsZero() || !facts.Decides(agent.ApplicationID, agent.EnvironmentID) {
			continue
		}
		decided.Agents++
		if CanaryBucket(agent.ID) < row.CanaryShare() {
			decided.InCanary++
		}
	}
	return PreviewAssignment(row, facts, decided), nil
}

func (s *MemoryStore) ChangePolicyAssignment(_ context.Context, actorID string, draft AssignmentDraft, expectedRevision int64) (PolicyAssignment, error) {
	if err := draft.Validate(); err != nil {
		return PolicyAssignment{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	facts, err := s.assignmentFacts(draft)
	if err != nil {
		return PolicyAssignment{}, err
	}
	row, err := DecideAssignment(draft, facts, expectedRevision)
	if err != nil {
		return PolicyAssignment{}, err
	}
	now := s.now()
	for i := range s.assignments {
		if s.assignments[i].SupersededAt == nil && s.assignments[i].Scope.Key() == draft.Scope.Key() {
			s.assignments[i].SupersededAt = &now
		}
	}
	s.assignmentRevision++
	row.ID, row.Revision, row.CreatedAt, row.CreatedBy = newID("pas"), s.assignmentRevision, now, s.actor(actorID)
	row.Scope = ScopeView{PolicyScope: draft.Scope}
	s.assignments = append(s.assignments, row)
	s.audit(actorID, "policy.assignment.change", row.ID, AssignmentAuditDetails(draft, row))
	view, _ := s.assignmentView(row)
	return view, nil
}

func (s *MemoryStore) assignmentFacts(draft AssignmentDraft) (AssignmentFacts, error) {
	scope, ok := s.scopeView(draft.Scope)
	if !ok {
		_, appFound := s.applications[draft.Scope.ApplicationID]
		return AssignmentFacts{}, ScopeNotFound(draft.Scope, appFound, false)
	}
	current := s.currentAssignments()
	facts := AssignmentFacts{Revision: s.assignmentRevision, Scope: scope, Current: Assignments{}}
	for _, key := range draft.Scope.ChainKeys() {
		if row, ok := current[key]; ok {
			facts.Current[key] = row
		}
	}
	for _, row := range current {
		facts.InnerCanary = facts.InnerCanary || row.canary() && draft.Scope.encloses(row.Scope.PolicyScope)
	}
	if draft.Action == RestoreAssignment {
		for _, row := range s.assignments {
			if row.ID != draft.RestoredID() {
				continue
			}
			if view, ok := s.assignmentView(row); ok {
				facts.Source = &view
			}
		}
	}
	if policyID, number := draft.TargetOf(facts.Source); policyID != "" {
		facts.Target.PolicyRef = PolicyRef{PolicyID: policyID, Version: number}
		if policy, ok := s.livePolicy(policyID); ok {
			facts.Target.PolicyFound, facts.Target.PolicyName = true, policy.Name
			facts.Target.ApplicationID, facts.Target.Archived = policy.ApplicationID, policy.ArchivedAt != nil
			if number >= 1 && number <= len(policy.versions) {
				facts.Target.VersionFound, facts.Target.RuleCount = true, policy.versions[number-1].RuleCount
			}
		}
	}
	return facts, nil
}

// insideAssignments are the current rows with a target of the scopes inside
// scope, by scope key.
func (s *MemoryStore) insideAssignments(scope PolicyScope) Assignments {
	inside := Assignments{}
	for key, row := range s.currentAssignments() {
		if row.Target != nil && scope.encloses(row.Scope.PolicyScope) {
			inside[key] = row
		}
	}
	return inside
}

// currentAssignments are the current rows of scopes that still exist, with
// their names.
func (s *MemoryStore) currentAssignments() Assignments {
	current := Assignments{}
	for _, row := range s.assignments {
		if row.SupersededAt != nil {
			continue
		}
		if view, ok := s.assignmentView(row); ok {
			current[row.Scope.Key()] = view
		}
	}
	return current
}

// assignmentView names a stored row's scope and policies; false when its scope
// no longer exists.
func (s *MemoryStore) assignmentView(row PolicyAssignment) (PolicyAssignment, bool) {
	scope, ok := s.scopeView(row.Scope.PolicyScope)
	row = row.Clone()
	row.Scope = scope
	for _, ref := range []*PolicyRef{row.Target, row.Baseline} {
		if ref == nil {
			continue
		}
		// Names and counts are derived from what exists now, never kept: a
		// reference to a missing version holds no rules.
		ref.PolicyName, ref.RuleCount = "", 0
		if policy := s.policy(ref.PolicyID); policy != nil {
			ref.PolicyName = policy.Name
		}
		if version, ok := s.storedVersion(ref.PolicyID, ref.Version); ok {
			ref.RuleCount = version.RuleCount
		}
	}
	return row, ok
}

func (s *MemoryStore) scopeView(scope PolicyScope) (ScopeView, bool) {
	view := ScopeView{PolicyScope: scope}
	if scope.Kind == ScopeOrganization {
		return view, true
	}
	app, ok := s.applications[scope.ApplicationID]
	if !ok {
		return view, false
	}
	view.ApplicationName = app.Name
	if scope.Kind == ScopeEnvironment {
		env, ok := s.environments[scope.EnvironmentID]
		if !ok || env.ApplicationID != app.ID {
			return view, false
		}
		view.EnvironmentName = env.Name
	}
	return view, true
}

// actor records the user with the id as the author of a write being made.
func (s *MemoryStore) actor(userID string) RecordedActor {
	return ActorFor(userID, s.users[userID].Email)
}

func (s *MemoryStore) policy(policyID string) *memoryPolicy {
	for _, policy := range s.policies {
		if policy.ID == policyID {
			return policy
		}
	}
	return nil
}

// livePolicy returns a policy that is not owned by a deleted application.
func (s *MemoryStore) livePolicy(policyID string) (*memoryPolicy, bool) {
	policy := s.policy(policyID)
	return policy, policy != nil && s.policyLive(policy)
}

func (s *MemoryStore) policyLive(policy *memoryPolicy) bool {
	_, ok := s.applications[policy.ApplicationID]
	return policy.ApplicationID == "" || ok
}

func (s *MemoryStore) policyNamed(name string, except string) bool {
	return slices.ContainsFunc(s.policies, func(policy *memoryPolicy) bool { return policy.Name == name && policy.ID != except })
}

func (s *MemoryStore) storedVersion(policyID string, number int) (PolicyVersion, bool) {
	policy := s.policy(policyID)
	if policy == nil || number < 1 || number > len(policy.versions) {
		return PolicyVersion{}, false
	}
	return policy.versions[number-1].PolicyVersion, true
}

func (s *MemoryStore) policySummary(policy *memoryPolicy) PolicySummary {
	summary := policy.PolicySummary
	summary.ArchivedAt = cloneTime(summary.ArchivedAt)
	summary.LatestVersion = len(policy.versions)
	summary.ApplicationName = s.applications[policy.ApplicationID].Name
	return summary
}

func (s *MemoryStore) policyDetail(policy *memoryPolicy) Policy {
	detail := Policy{PolicySummary: s.policySummary(policy), Versions: make([]PolicyVersionSummary, 0, len(policy.versions))}
	for i := len(policy.versions) - 1; i >= 0; i-- {
		detail.Versions = append(detail.Versions, s.policyVersion(policy.versions[i]).PolicyVersionSummary)
	}
	detail.Assignments = s.currentAssignments().UsedBy(policy.ID, nil)
	detail.AssignmentCount = len(detail.Assignments)
	return detail
}

func (s *MemoryStore) policyVersion(version memoryVersion) PolicyVersion {
	view := version.PolicyVersion
	author := *view.CreatedBy
	view.CreatedBy, view.Rules = &author, CloneRules(view.Rules)
	return view
}
