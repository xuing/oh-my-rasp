package control

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// The canary bucket is FNV-1a 32-bit over the agent id's UTF-8 bytes, modulo
// 100. Agents and other implementations can check themselves against these.
func TestCanaryBucketVectors(t *testing.T) {
	for _, tc := range []struct {
		agentID string
		hash    uint32
		bucket  int
	}{
		{"", 0x811c9dc5, 61},
		{"a", 0xe40c292c, 20},
		{"agt_0000000000000000", 0x8fec35e0, 76},
		{"agt_3f9c2a1b7d4e5f60", 0x41d985a6, 66},
		{"agt_ffffffffffffffff", 0x977d40c0, 92},
		{"agt_émoji", 0xc0fea32d, 89},
	} {
		if int(tc.hash%100) != tc.bucket {
			t.Fatalf("vector %q is wrong", tc.agentID)
		}
		if got := CanaryBucket(tc.agentID); got != tc.bucket {
			t.Fatalf("CanaryBucket(%q) = %d, want %d", tc.agentID, got, tc.bucket)
		}
	}
}

func TestResolveWalksFromEnvironmentToOrganization(t *testing.T) {
	org := PolicyAssignment{ID: "pas_org", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeOrganization}}, Target: &PolicyRef{PolicyID: "pol_org", Version: 1, RuleCount: 1}, CanaryPercent: 100}
	app := PolicyAssignment{ID: "pas_app", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeApplication, ApplicationID: "app_a"}}, CanaryPercent: 100}
	env := PolicyAssignment{ID: "pas_env", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeEnvironment, ApplicationID: "app_a", EnvironmentID: "env_a"}}, Target: &PolicyRef{PolicyID: "pol_canary", Version: 2, RuleCount: 1}, CanaryPercent: 77, Baseline: &PolicyRef{PolicyID: "pol_org", Version: 1, RuleCount: 1}}
	current := NewAssignments([]PolicyAssignment{org, app, env})

	// "agt_3f9c2a1b7d4e5f60" is in bucket 66, "agt_0000000000000000" in 76 and "agt_ffffffffffffffff" in 92.
	for _, tc := range []struct {
		agentID, envID, policyID, assignmentID, rollout string
	}{
		{"agt_3f9c2a1b7d4e5f60", "env_a", "pol_canary", "pas_env", RolloutCanary},
		{"agt_0000000000000000", "env_a", "pol_canary", "pas_env", RolloutCanary},
		{"agt_ffffffffffffffff", "env_a", "pol_org", "pas_env", RolloutBaseline},
		{"agt_ffffffffffffffff", "env_b", "pol_org", "pas_org", RolloutFull},
	} {
		got, err := current.Resolve(tc.agentID, "app_a", tc.envID)
		if err != nil || got.PolicyID != tc.policyID || got.AssignmentID != tc.assignmentID || got.Rollout != tc.rollout {
			t.Fatalf("%s in %s: %#v, %v", tc.agentID, tc.envID, got, err)
		}
	}
	if got, err := NewAssignments(nil).Resolve("agt_x", "app_a", "env_a"); got != nil || err != nil {
		t.Fatalf("nothing assigned: %#v, %v", got, err)
	}
	env.Baseline = nil
	if _, err := NewAssignments([]PolicyAssignment{env}).Resolve("agt_ffffffffffffffff", "app_a", "env_a"); !errors.Is(err, ErrInconsistentAssignment) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a canary without baseline must be unavailable, got %v", err)
	}
}

func TestMemoryStoreAnswersUnavailableForInconsistentAssignments(t *testing.T) {
	store := NewMemoryStore(time.Now)
	agent, err := store.RegisterAgent(t.Context(), "app_default", store.applications["app_default"].Secret, Agent{EnvironmentID: "env_default", Hostname: "h"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	store.assignments = append(store.assignments, PolicyAssignment{ID: "pas_dangling", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeOrganization}}, Target: &PolicyRef{PolicyID: "pol_gone", Version: 1}, CanaryPercent: 100})
	if _, err := store.GetAgentPolicy(t.Context(), agent.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a dangling target must be unavailable, got %v", err)
	}
}

func TestAssignmentDraftNamesWhatItsActionNeeds(t *testing.T) {
	app := PolicyScope{Kind: ScopeApplication, ApplicationID: "app_a"}
	for _, tc := range []struct {
		label string
		draft AssignmentDraft
		paths []string
	}{
		{"full assignment", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(1)}, nil},
		{"canary", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(1), CanaryPercent: percent(10)}, nil},
		{"restore", AssignmentDraft{Scope: app, Action: RestoreAssignment, AssignmentID: new("pas_a")}, nil},
		{"unassign", AssignmentDraft{Scope: PolicyScope{Kind: ScopeOrganization}, Action: UnassignPolicy}, nil},
		{"assign without version", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a")}, []string{"/version"}},
		{"restore with policy", AssignmentDraft{Scope: app, Action: RestoreAssignment, AssignmentID: new("pas_a"), PolicyID: new("pol_a")}, []string{"/policy_id"}},
		{"unassign with percentage", AssignmentDraft{Scope: app, Action: UnassignPolicy, CanaryPercent: percent(50)}, []string{"/canary_percent"}},
		{"unassign with an empty policy", AssignmentDraft{Scope: app, Action: UnassignPolicy, PolicyID: new("")}, []string{"/policy_id"}},
		{"unassign with an empty assignment", AssignmentDraft{Scope: app, Action: UnassignPolicy, AssignmentID: new("")}, []string{"/assignment_id"}},
		{"assign with an empty assignment", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(1), AssignmentID: new("")}, []string{"/assignment_id"}},
		{"assign with an empty policy", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new(""), Version: new(1)}, []string{"/policy_id"}},
		{"restore with an empty assignment", AssignmentDraft{Scope: app, Action: RestoreAssignment, AssignmentID: new("")}, []string{"/assignment_id"}},
		{"the highest version", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(MaxPolicyVersion)}, nil},
		{"a version past an integer column", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(MaxPolicyVersion + 1)}, []string{"/version"}},
		{"percentage over 100", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(1), CanaryPercent: percent(101)}, []string{"/canary_percent"}},
		{"explicit zero percentage", AssignmentDraft{Scope: app, Action: AssignPolicy, PolicyID: new("pol_a"), Version: new(1), CanaryPercent: percent(0)}, []string{"/canary_percent"}},
		{"organization with application", AssignmentDraft{Scope: PolicyScope{Kind: ScopeOrganization, ApplicationID: "app_a"}, Action: UnassignPolicy}, []string{"/scope/application_id"}},
		{"environment without ids", AssignmentDraft{Scope: PolicyScope{Kind: ScopeEnvironment}, Action: UnassignPolicy}, []string{"/scope/application_id", "/scope/environment_id"}},
		{"unknown action", AssignmentDraft{Scope: app, Action: "rollback"}, []string{"/action"}},
	} {
		err := tc.draft.Validate()
		var validation ValidationError
		errors.As(err, &validation)
		var paths []string
		for _, field := range validation.Fields {
			paths = append(paths, field.Path)
		}
		if len(paths) != len(tc.paths) || (len(paths) > 0 && paths[0] != tc.paths[0]) || (len(paths) > 1 && paths[1] != tc.paths[1]) {
			t.Fatalf("%s: problems at %v, want %v", tc.label, paths, tc.paths)
		}
	}
}

func TestHistoryCursorsBelongToTheirScope(t *testing.T) {
	app := PolicyScope{Kind: ScopeApplication, ApplicationID: "app_a"}
	cursor := HistoryCursor(app, 42)
	if revision, err := ParseHistoryCursor(app, cursor); err != nil || revision != 42 {
		t.Fatalf("round trip: %d, %v", revision, err)
	}
	for _, bad := range []string{"", "!!", HistoryCursor(PolicyScope{Kind: ScopeOrganization}, 42), HistoryCursor(app, 0)} {
		if _, err := ParseHistoryCursor(app, bad); err == nil {
			t.Fatalf("cursor %q was accepted", bad)
		}
	}
}

func TestPolicyVisibleToNarrowsAssignments(t *testing.T) {
	policy := Policy{Assignments: []PolicyAssignment{
		{ID: "org", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeOrganization}}},
		{ID: "a", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeApplication, ApplicationID: "app_a"}}},
		{ID: "b", Scope: ScopeView{PolicyScope: PolicyScope{Kind: ScopeEnvironment, ApplicationID: "app_b", EnvironmentID: "env_b"}}},
	}}
	visible := policy.VisibleTo(tenancy.Scope{"app_a"})
	if visible.AssignmentCount != 2 || visible.Assignments[0].ID != "org" || visible.Assignments[1].ID != "a" {
		t.Fatalf("visible to app_a: %#v", visible.Assignments)
	}
	if all := policy.VisibleTo(nil); all.AssignmentCount != 3 {
		t.Fatalf("unrestricted: %d", all.AssignmentCount)
	}
}

func percent(value int) *int { return &value }

func TestNextPolicyVersionBuildsOnPositiveVersionsOnly(t *testing.T) {
	for _, tc := range []struct {
		highest int
		want    int
		err     error
	}{
		{math.MinInt32, 1, nil}, {-1, 1, nil}, {0, 1, nil}, {1, 2, nil},
		{MaxPolicyVersion - 1, MaxPolicyVersion, nil}, {MaxPolicyVersion, 0, ErrPolicyVersionsExhausted},
	} {
		if got, err := NextPolicyVersion(tc.highest); got != tc.want || err != tc.err {
			t.Errorf("after %d: %d, %v; want %d, %v", tc.highest, got, err, tc.want, tc.err)
		}
	}
}
