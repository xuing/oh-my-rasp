package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// The checks below need a store with no assignments yet: installation-wide
// assignments reach every agent of the store.

type fleet struct {
	t     *testing.T
	store control.Store
	actor storetest.Actor
}

func newFleet(t *testing.T, store control.Store, admin storetest.Actor) fleet {
	t.Helper()
	return fleet{t: t, store: store, actor: admin}
}

func logRule(name string) control.Rule {
	return control.Rule{Name: name, Hook: "command", Action: "log", Severity: "high", Expression: "message contains " + name}
}

func (f fleet) application(name string) (control.Application, control.Environment) {
	f.t.Helper()
	app, err := f.store.CreateApplication(f.actor.In(f.t.Context()), control.Application{Name: name + " " + control.NewID("app")})
	if err != nil {
		f.t.Fatalf("create application: %v", err)
	}
	return app, f.environment(app, "production")
}

func (f fleet) environment(app control.Application, name string) control.Environment {
	f.t.Helper()
	env, err := f.store.CreateEnvironment(f.actor.In(f.t.Context()), app.ID, control.Environment{Name: name + " " + control.NewID("env"), Kind: "production"})
	if err != nil {
		f.t.Fatalf("create environment: %v", err)
	}
	return env
}

func (f fleet) policy(name string, applicationID string, rules ...control.Rule) control.Policy {
	f.t.Helper()
	if len(rules) == 0 {
		rules = []control.Rule{logRule(name)}
	}
	policy, err := f.store.CreatePolicy(f.actor.In(f.t.Context()), control.PolicyDraft{Name: name + " " + control.NewID("pol"), ApplicationID: applicationID, Rules: rules})
	if err != nil {
		f.t.Fatalf("create policy %s: %v", name, err)
	}
	return policy
}

func (f fleet) version(policyID string, rules ...control.Rule) control.PolicyVersion {
	f.t.Helper()
	version, created, err := f.store.CreatePolicyVersion(f.actor.In(f.t.Context()), policyID, rules, "", latest(f.t, f.store, policyID))
	if err != nil || !created {
		f.t.Fatalf("create version: created %v, %v", created, err)
	}
	return version
}

// policyNow reads the policy as an edit of it is prepared: at its revision,
// on its latest version.
func policyNow(t *testing.T, store control.Store, policyID string) control.Policy {
	t.Helper()
	policy, err := store.GetPolicy(t.Context(), policyID)
	if err != nil {
		t.Fatalf("read policy %s: %v", policyID, err)
	}
	return policy
}

func latest(t *testing.T, store control.Store, policyID string) int {
	t.Helper()
	return policyNow(t, store, policyID).LatestVersion
}

// setArchived archives or restores the policy as an administrator who read it
// first.
func setArchived(t *testing.T, store control.Store, admin storetest.Actor, policyID string, archived bool) (control.Policy, error) {
	t.Helper()
	patch := control.PolicyPatch{ExpectedRevision: policyNow(t, store, policyID).Revision, Archived: &archived}
	return store.UpdatePolicy(admin.In(t.Context()), policyID, patch)
}

func (f fleet) agent(app control.Application, env control.Environment, hostname string) control.Agent {
	f.t.Helper()
	agent, err := storetest.RegisterAgent(f.t.Context(), f.store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: hostname, Runtime: "java", Version: "1.4.0"})
	if err != nil {
		f.t.Fatalf("register agent: %v", err)
	}
	return agent
}

func (f fleet) revision() int64 {
	f.t.Helper()
	list, err := f.store.ListPolicyAssignments(f.t.Context(), control.AssignmentQuery{})
	if err != nil {
		f.t.Fatalf("list assignments: %v", err)
	}
	return list.Revision
}

func (f fleet) change(draft control.AssignmentDraft) (control.PolicyAssignment, error) {
	f.t.Helper()
	if err := draft.Validate(); err != nil {
		f.t.Fatalf("draft %#v is malformed: %v", draft, err)
	}
	return f.store.ChangePolicyAssignment(f.actor.In(f.t.Context()), draft, f.revision())
}

func (f fleet) assign(draft control.AssignmentDraft) control.PolicyAssignment {
	f.t.Helper()
	row, err := f.change(draft)
	if err != nil {
		f.t.Fatalf("change %#v: %v", draft, err)
	}
	return row
}

func full(scope control.PolicyScope, policyID string, version int) control.AssignmentDraft {
	return control.AssignmentDraft{Scope: scope, Action: control.AssignPolicy, PolicyID: new(policyID), Version: &version}
}

func canary(scope control.PolicyScope, policyID string, version int, percent int) control.AssignmentDraft {
	draft := full(scope, policyID, version)
	draft.CanaryPercent = &percent
	return draft
}

var installation = control.PolicyScope{Kind: control.ScopeInstallation}

func applicationScope(app control.Application) control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: app.ID}
}

func environmentScope(env control.Environment) control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeEnvironment, ApplicationID: env.ApplicationID, EnvironmentID: env.ID}
}

func ref(policy control.Policy, version int) *control.PolicyRef {
	return &control.PolicyRef{PolicyID: policy.ID, PolicyName: policy.Name, Version: version}
}

func sameRef(got *control.PolicyRef, want *control.PolicyRef) bool {
	return (got == nil && want == nil) || (got != nil && want != nil && got.PolicyID == want.PolicyID && got.PolicyName == want.PolicyName && got.Version == want.Version && got.RuleCount > 0)
}

// requireAssignmentConflict checks a refusal that is not about staleness: a
// 409 that names no /expected_ member.
func requireAssignmentConflict(t *testing.T, label string, err error) {
	t.Helper()
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || strings.HasPrefix(conflict.Field, "/expected_") || conflict.Message == "" {
		t.Fatalf("%s: expected a conflict without an /expected_ member, got %v", label, err)
	}
}

func requireField(t *testing.T, label string, err error, path string, code string) {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) || len(validation.Fields) != 1 || validation.Fields[0].Path != path || validation.Fields[0].Code != code {
		t.Fatalf("%s: expected %s %s, got %#v (%v)", label, path, code, validation.Fields, err)
	}
}

// agentsOfDeletedApplicationsAreGone checks that deleting an application
// takes its agents out of every agent read.
func agentsOfDeletedApplicationsAreGone(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Doomed")
	agent := f.agent(app, env, "doomed-1")
	page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID})
	if err != nil || page.Total != 1 || page.Items[0].ID != agent.ID {
		t.Fatalf("before deletion: %#v, %v", page, err)
	}
	if err := store.DeleteApplication(admin.In(ctx), app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	page, err = store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), IncludeIgnored: true})
	if err != nil {
		t.Fatalf("list agents: %v", err)
	}
	if slices.ContainsFunc(page.Items, func(view control.AgentView) bool { return view.ID == agent.ID }) {
		t.Fatalf("the agent of a deleted application is listed: %#v", page.Items)
	}
	if _, err := store.GetAgent(ctx, agent.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("get agent of a deleted application: expected ErrNotFound, got %v", err)
	}
	report, err := store.DeleteAgents(admin.In(ctx), []string{agent.ID})
	if err != nil || len(report.IDs) != 0 {
		t.Fatalf("deleting an agent of a deleted application reports %#v, %v", report, err)
	}
}

// policyVersionsAreImmutableAndShared checks one allocation path: identical
// normalized rules return the version that holds them, other rules make the
// next version, and invalid or oversized rule lists are refused.
func policyVersionsAreImmutableAndShared(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	policy := f.policy("Versions", "", logRule("first"))
	if len(policy.Versions) != 1 || policy.LatestVersion != 1 || policy.Versions[0].RuleCount != 1 {
		t.Fatalf("a policy starts with one version: %#v", policy)
	}
	first, err := store.GetPolicyVersion(ctx, policy.ID, 1)
	if err != nil || first.Rules[0].ID == "" || first.CreatedBy == nil || first.CreatedBy.ID != admin.User.ID {
		t.Fatalf("version 1: %#v, %v", first, err)
	}

	spaced := logRule("first")
	spaced.Name, spaced.Expression = " first ", " message contains first "
	for label, rules := range map[string][]control.Rule{"same rules": {spaced}, "stored rules with their ids": first.Rules} {
		again, created, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, rules, "again", 1)
		if err != nil || created || again.Version != 1 {
			t.Fatalf("%s: expected version 1 again, got %d created=%v, %v", label, again.Version, created, err)
		}
	}
	second := f.version(policy.ID, logRule("second"))
	if second.Version != 2 {
		t.Fatalf("other rules make version 2, got %d", second.Version)
	}
	unchanged, err := store.GetPolicyVersion(ctx, policy.ID, 1)
	if err != nil || unchanged.Rules[0].Name != "first" || unchanged.Note != "" {
		t.Fatalf("version 1 changed: %#v, %v", unchanged, err)
	}
	var stale control.ConflictError
	if _, _, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, []control.Rule{logRule("drafted on 1")}, "", 1); !errors.As(err, &stale) ||
		stale.Field != "/based_on_latest" || stale.Current.(control.Policy).LatestVersion != 2 {
		t.Fatalf("a version drafted on version 1 after version 2 must be refused with the policy as it is now, got %v", err)
	}
	if reverted, created, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, first.Rules, "back", 2); err != nil || created || reverted.Version != 1 {
		t.Fatalf("version 1's rules drafted on the latest version answer version 1: %d created=%v, %v", reverted.Version, created, err)
	}

	restored, created, err := store.RestorePolicyDefaults(admin.In(ctx), policy.ID, "block", 2)
	if err != nil || !created || restored.Version != 3 || restored.RuleCount != len(control.DefaultPolicyRules("block")) {
		t.Fatalf("restore defaults: %d created=%v, %v", restored.Version, created, err)
	}
	again, created, err := store.RestorePolicyDefaults(admin.In(ctx), policy.ID, "block", 3)
	if err != nil || created || again.Version != 3 {
		t.Fatalf("restoring defaults again: %d created=%v, %v", again.Version, created, err)
	}
	logging, created, err := store.RestorePolicyDefaults(admin.In(ctx), policy.ID, "log", 3)
	if err != nil || !created || logging.Version != 4 || slices.ContainsFunc(logging.Rules, func(rule control.Rule) bool { return rule.Action != "log" }) {
		t.Fatalf("the defaults that only log are another version: %d created=%v, %v", logging.Version, created, err)
	}

	_, _, err = store.CreatePolicyVersion(admin.In(ctx), policy.ID, []control.Rule{}, "", 4)
	requireField(t, "empty rules", err, "/rules", control.FieldTooShort)
	big := logRule("big")
	big.Description = strings.Repeat("x", control.MaxEncodedRulesBytes)
	_, _, err = store.CreatePolicyVersion(admin.In(ctx), policy.ID, []control.Rule{big}, "", 4)
	requireField(t, "oversized rules", err, "/rules", control.FieldTooLong)
	bad := logRule("bad")
	bad.Type, bad.When = "declarative", []declarative.Predicate{{Field: "arg", Op: "matches", Value: "("}}
	_, _, err = store.CreatePolicyVersion(admin.In(ctx), policy.ID, []control.Rule{logRule("ok"), bad}, "", 4)
	requireField(t, "bad predicate", err, "/rules/1/when/0/value", control.FieldInvalidFormat)

	if _, _, err := store.CreatePolicyVersion(admin.In(ctx), "pol_missing", []control.Rule{logRule("x")}, "", 0); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("version of a missing policy: %v", err)
	}
	if _, err := setArchived(t, store, admin, policy.ID, true); err != nil {
		t.Fatalf("archive: %v", err)
	}
	_, _, err = store.CreatePolicyVersion(admin.In(ctx), policy.ID, []control.Rule{logRule("late")}, "", 3)
	requireAssignmentConflict(t, "version of an archived policy", err)
}

// concurrentIdenticalVersionsAllocateOnce checks that racing requests drafted
// on the same latest version make one version: the first makes version 2, and
// every other one learns that it was drafted on a version that is no longer
// the latest.
func concurrentIdenticalVersionsAllocateOnce(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	policy := f.policy("Race", "")
	versions, created := make([]int, 8), make([]bool, 8)
	var wg sync.WaitGroup
	for i := range versions {
		wg.Go(func() {
			version, made, err := store.CreatePolicyVersion(admin.In(t.Context()), policy.ID, []control.Rule{logRule("raced")}, "", 1)
			var stale control.ConflictError
			if err != nil && (!errors.As(err, &stale) || stale.Field != "/based_on_latest") {
				t.Errorf("racer %d: %v", i, err)
			}
			versions[i], created[i] = version.Version, made
		})
	}
	wg.Wait()
	if made := slices.DeleteFunc(slices.Clone(versions), func(version int) bool { return version == 0 }); !slices.Equal(made, []int{2}) {
		t.Fatalf("racers got versions %v, want one version 2", versions)
	}
	if count := len(slices.DeleteFunc(slices.Clone(created), func(made bool) bool { return !made })); count != 1 {
		t.Fatalf("%d racers report a new version, want 1", count)
	}
}

// policiesAreVisibleByScope checks that a caller limited to applications sees
// installation-wide policies and its applications' policies, with only the
// assignments of scopes it sees, and that an assigned policy cannot be
// archived.
func policiesAreVisibleByScope(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	appA, envA := f.application("Visible A")
	appB, envB := f.application("Visible B")
	shared, ownA, ownB := f.policy("Shared", ""), f.policy("Own A", appA.ID), f.policy("Own B", appB.ID)
	f.assign(full(installation, shared.ID, 1))
	f.assign(full(environmentScope(envB), shared.ID, 1))
	f.assign(full(applicationScope(appA), ownA.ID, 1))
	f.assign(full(environmentScope(envA), shared.ID, 1))
	scopeA := tenancy.Only(appA.ID)

	summaries, err := store.ListPolicies(ctx, control.PolicyQuery{Scope: scopeA})
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	counts := map[string]int{}
	for _, summary := range summaries {
		counts[summary.ID] = summary.AssignmentCount
	}
	if _, ok := counts[ownB.ID]; ok {
		t.Fatalf("application B's policy is visible to a caller limited to A: %#v", summaries)
	}
	if counts[shared.ID] != 2 || counts[ownA.ID] != 1 {
		t.Fatalf("counts %v, want shared 2 (installation and A's environment) and own A 1", counts)
	}
	detail, err := store.GetPolicy(ctx, shared.ID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if detail.AssignmentCount != 3 || len(detail.VisibleTo(scopeA).Assignments) != 2 || detail.VisibleTo(scopeA).AssignmentCount != 2 {
		t.Fatalf("assignments %#v, visible to A %#v", detail.Assignments, detail.VisibleTo(scopeA).Assignments)
	}

	_, err = setArchived(t, store, admin, shared.ID, true)
	requireAssignmentConflict(t, "archiving an assigned policy", err)
	if _, err := setArchived(t, store, admin, ownB.ID, true); err != nil {
		t.Fatalf("archive an unassigned policy: %v", err)
	}
	live, _ := store.ListPolicies(ctx, control.PolicyQuery{Scope: tenancy.All()})
	gone, _ := store.ListPolicies(ctx, control.PolicyQuery{Scope: tenancy.All(), Archived: true})
	if slices.ContainsFunc(live, func(p control.PolicySummary) bool { return p.ID == ownB.ID }) || !slices.ContainsFunc(gone, func(p control.PolicySummary) bool { return p.ID == ownB.ID && p.ArchivedAt != nil }) {
		t.Fatalf("archived filter: live %#v archived %#v", live, gone)
	}
	f.assign(control.AssignmentDraft{Scope: environmentScope(envB), Action: control.UnassignPolicy})
	if _, err := setArchived(t, store, admin, ownA.ID, true); err == nil {
		t.Fatal("archived a policy application A still runs")
	}
}

// assignmentChangesSerializeOnOneRevision checks the assignment revision:
// every change raises it, and a change prepared against an older one is
// refused on /expected_revision.
func assignmentChangesSerializeOnOneRevision(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, _ := f.application("Serial")
	policy := f.policy("Serial", "")
	start := f.revision()
	row := f.assign(full(installation, policy.ID, 1))
	if row.Revision != start+1 || f.revision() != start+1 {
		t.Fatalf("revision after one change: row %d list %d, want %d", row.Revision, f.revision(), start+1)
	}
	_, err := store.ChangePolicyAssignment(admin.In(ctx), full(applicationScope(app), policy.ID, 1), start)
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Field != "/expected_revision" {
		t.Fatalf("stale change: expected a conflict on /expected_revision, got %v", err)
	}

	results := make([]error, 6)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			_, results[i] = store.ChangePolicyAssignment(admin.In(ctx), full(applicationScope(app), policy.ID, 1), start+1)
		})
	}
	wg.Wait()
	won := 0
	for _, err := range results {
		switch {
		case err == nil:
			won++
		case !errors.As(err, &conflict) || conflict.Field != "/expected_revision":
			t.Fatalf("racer: %v", err)
		}
	}
	if won != 1 || f.revision() != start+2 {
		t.Fatalf("%d racers won and revision is %d, want 1 and %d", won, f.revision(), start+2)
	}
}

// canaryAssignmentsFollowTheTreeRules checks when a partial assignment may
// start, what it falls back to, and that its baseline is captured once.
func canaryAssignmentsFollowTheTreeRules(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	app, env := f.application("Canary")
	base, next, other := f.policy("Base", ""), f.policy("Next", ""), f.policy("Other", "")
	f.version(base.ID, logRule("base two"))

	_, err := f.change(canary(applicationScope(app), next.ID, 1, 50))
	requireAssignmentConflict(t, "canary with nothing to fall back to", err)

	f.assign(full(installation, base.ID, 1))
	row := f.assign(canary(applicationScope(app), next.ID, 1, 50))
	if row.CanaryPercent != 50 || !sameRef(row.Baseline, ref(base, 1)) || !sameRef(row.Target, ref(next, 1)) {
		t.Fatalf("canary over the installation's full assignment: %#v", row)
	}
	f.assign(full(installation, base.ID, 2))
	row = f.assign(canary(applicationScope(app), next.ID, 1, 30))
	if row.CanaryPercent != 30 || !sameRef(row.Baseline, ref(base, 1)) {
		t.Fatalf("a percentage change keeps the captured baseline: %#v", row)
	}
	_, err = f.change(canary(applicationScope(app), other.ID, 1, 20))
	requireAssignmentConflict(t, "new target on a canary scope", err)
	_, err = f.change(canary(environmentScope(env), other.ID, 1, 20))
	requireAssignmentConflict(t, "canary below a canary", err)
	_, err = f.change(canary(installation, other.ID, 1, 20))
	requireAssignmentConflict(t, "canary above a canary", err)
	canaryRow := row

	row = f.assign(full(applicationScope(app), other.ID, 1))
	if row.Baseline != nil || row.CanaryPercent != 100 {
		t.Fatalf("a full assignment has no baseline: %#v", row)
	}
	unassigned := f.assign(control.AssignmentDraft{Scope: applicationScope(app), Action: control.UnassignPolicy})
	if unassigned.Target != nil {
		t.Fatalf("unassign writes a row without target: %#v", unassigned)
	}
	_, err = f.change(control.AssignmentDraft{Scope: applicationScope(app), Action: control.UnassignPolicy})
	requireAssignmentConflict(t, "unassigning an unassigned scope", err)

	_, err = f.change(control.AssignmentDraft{Scope: applicationScope(app), Action: control.RestoreAssignment, AssignmentID: new(canaryRow.ID)})
	requireAssignmentConflict(t, "restoring a canary whose baseline the scope no longer falls back to", err)
	f.assign(full(installation, base.ID, 1))
	restored := f.assign(control.AssignmentDraft{Scope: applicationScope(app), Action: control.RestoreAssignment, AssignmentID: new(canaryRow.ID)})
	if restored.RestoredFrom != canaryRow.ID || restored.CanaryPercent != 30 || !sameRef(restored.Target, ref(next, 1)) || !sameRef(restored.Baseline, ref(base, 1)) {
		t.Fatalf("restore copies target, percentage and baseline: %#v", restored)
	}
	_, err = f.change(control.AssignmentDraft{Scope: environmentScope(env), Action: control.RestoreAssignment, AssignmentID: new(canaryRow.ID)})
	if !errors.Is(err, control.ErrAssignmentNotInScope) {
		t.Fatalf("restoring another scope's assignment: expected ErrAssignmentNotInScope, got %v", err)
	}
}

// onlyAssignablePoliciesAreAssigned checks the policy and version an
// assignment names.
func onlyAssignablePoliciesAreAssigned(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	appA, _ := f.application("Assignable A")
	appB, _ := f.application("Assignable B")
	shared, ownA, retired := f.policy("Shared", ""), f.policy("Own A", appA.ID), f.policy("Retired", "")
	if _, err := setArchived(t, store, admin, retired.ID, true); err != nil {
		t.Fatalf("archive: %v", err)
	}
	for _, tc := range []struct {
		label string
		draft control.AssignmentDraft
		path  string
		code  string
	}{
		{"missing policy", full(installation, "pol_missing", 1), "/policy_id", control.FieldNotFound},
		{"archived policy", full(installation, retired.ID, 1), "/policy_id", control.FieldNotAllowed},
		{"application policy at the installation", full(installation, ownA.ID, 1), "/policy_id", control.FieldNotAllowed},
		{"application policy at another application", full(applicationScope(appB), ownA.ID, 1), "/policy_id", control.FieldNotAllowed},
		{"missing version", full(installation, shared.ID, 9), "/version", control.FieldNotFound},
		{"missing application", full(control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: "app_missing"}, shared.ID, 1), "/scope/application_id", control.FieldNotFound},
	} {
		_, err := f.change(tc.draft)
		requireField(t, tc.label, err, tc.path, tc.code)
		_, err = store.PreviewPolicyAssignment(ctx, tc.draft)
		requireField(t, tc.label+" (preview)", err, tc.path, tc.code)
	}
	f.assign(full(applicationScope(appA), ownA.ID, 1))
}

// previewCountsTheBlastRadius checks a preview's counts against the agents
// it decides and the revision it was read at.
func previewCountsTheBlastRadius(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Blast")
	overridden := f.environment(app, "staging")
	base, next := f.policy("Base", ""), f.policy("Next", "")
	f.assign(full(installation, base.ID, 1))
	f.assign(full(environmentScope(overridden), base.ID, 1))
	var decided []control.Agent
	for _, hostname := range []string{"a", "b", "c", "d", "e", "f"} {
		decided = append(decided, f.agent(app, env, "blast-"+hostname))
	}
	f.agent(app, overridden, "blast-staging")
	ignored := f.agent(app, env, "blast-ignored")
	yes := true
	if _, err := store.UpdateAgent(admin.In(ctx), ignored.ID, control.AgentPatch{ExpectedRevision: ignored.Revision, Ignored: &yes}); err != nil {
		t.Fatalf("ignore agent: %v", err)
	}

	preview, err := store.PreviewPolicyAssignment(ctx, canary(applicationScope(app), next.ID, 1, 50))
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	inCanary := 0
	for _, agent := range decided {
		if control.CanaryBucket(agent.ID) < 50 {
			inCanary++
		}
	}
	if preview.Revision != f.revision() || preview.AffectedAgents != len(decided) {
		t.Fatalf("preview %#v, want %d affected", preview, len(decided))
	}
	// Whatever the ids' buckets, the agents in the canary go from Base to Next
	// and the others stay on Base.
	requireChanges(t, "a canary", preview, map[[2]string]int{{base.Name, next.Name}: inCanary, {base.Name, base.Name}: len(decided) - inCanary})
	lowest := 100
	for _, agent := range decided {
		lowest = min(lowest, control.CanaryBucket(agent.ID)+1)
	}
	if preview.SmallestCanaryPercent != lowest {
		t.Fatalf("the smallest canary that reaches an agent is %d%%, want %d%%", preview.SmallestCanaryPercent, lowest)
	}
	if !sameRef(preview.Baseline, ref(base, 1)) || !sameRef(preview.Target, ref(next, 1)) || len(preview.OverriddenScopes) != 1 || preview.OverriddenScopes[0].EnvironmentID != overridden.ID {
		t.Fatalf("preview refs and overridden scopes: %#v", preview)
	}

	unassign, err := store.PreviewPolicyAssignment(ctx, control.AssignmentDraft{Scope: installation, Action: control.UnassignPolicy})
	if err != nil {
		t.Fatalf("preview unassign: %v", err)
	}
	// Of the agents, the six decided by the installation lose it, the staging
	// agent keeps its environment's and the ignored one is not counted.
	if unassign.Target != nil || unassign.AffectedAgents != len(decided) {
		t.Fatalf("unassigning the installation: %#v, want %d affected agents", unassign, len(decided))
	}
	requireChanges(t, "unassigning the installation", unassign, map[[2]string]int{{base.Name, ""}: len(decided)})
	if f.revision() != preview.Revision {
		t.Fatal("a preview changed the revision")
	}

	// Growing and ending the canary start from what each agent runs in it.
	f.assign(canary(applicationScope(app), next.ID, 1, 50))
	all, err := store.PreviewPolicyAssignment(ctx, full(applicationScope(app), next.ID, 1))
	if err != nil {
		t.Fatalf("preview a full rollout: %v", err)
	}
	requireChanges(t, "a full rollout", all, map[[2]string]int{{next.Name, next.Name}: inCanary, {base.Name, next.Name}: len(decided) - inCanary})
	back, err := store.PreviewPolicyAssignment(ctx, control.AssignmentDraft{Scope: applicationScope(app), Action: control.UnassignPolicy})
	if err != nil {
		t.Fatalf("preview the end of a canary: %v", err)
	}
	requireChanges(t, "the end of a canary", back, map[[2]string]int{{next.Name, base.Name}: inCanary, {base.Name, base.Name}: len(decided) - inCanary})

	empty, err := store.PreviewPolicyAssignment(ctx, full(environmentScope(f.environment(app, "empty")), next.ID, 1))
	if err != nil || len(empty.Changes) != 0 || empty.SmallestCanaryPercent != 0 {
		t.Fatalf("a scope without agents changes nothing and no canary reaches one: %#v, %v", empty, err)
	}
}

// requireChanges checks a preview's changes by the names of the policies the
// agents go from and to; a pair no agent takes must not be listed.
func requireChanges(t *testing.T, label string, preview control.AssignmentPreview, want map[[2]string]int) {
	t.Helper()
	name := func(ref *control.PolicyRef) string {
		if ref == nil {
			return ""
		}
		return ref.PolicyName
	}
	got := map[[2]string]int{}
	for _, change := range preview.Changes {
		got[[2]string{name(change.From), name(change.To)}] = change.Agents
	}
	maps.DeleteFunc(want, func(_ [2]string, agents int) bool { return agents == 0 })
	if len(got) != len(preview.Changes) || !maps.Equal(got, want) {
		t.Fatalf("%s: agents change %v, want %v", label, got, want)
	}
}

// coverageCountsWhatAgentsRun checks that coverage says of each environment
// what the agent list says of its agents, and which assignment is in force.
func coverageCountsWhatAgentsRun(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, production := f.application("Covered")
	staging, empty := f.environment(app, "staging"), f.environment(app, "vacant")
	bare, bareEnv := f.application("Uncovered")
	base, next := f.policy("Base", ""), f.policy("Next", "")
	inherited := f.assign(full(applicationScope(app), base.ID, 1))
	f.assign(full(environmentScope(staging), base.ID, 1))
	own := f.assign(canary(environmentScope(staging), next.ID, 1, 50))
	for i := range 6 {
		agent := f.agent(app, staging, fmt.Sprintf("covered-staging-%d", i))
		if i < 2 {
			if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, "online", &control.AgentRuntimeState{Mode: "monitor"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	blocking := f.agent(app, production, "covered-production")
	if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), blocking.ID, "online", &control.AgentRuntimeState{Mode: "block"}); err != nil {
		t.Fatal(err)
	}
	ignored := f.agent(app, production, "covered-ignored")
	if _, err := store.UpdateAgent(admin.In(ctx), ignored.ID, control.AgentPatch{ExpectedRevision: ignored.Revision, Ignored: new(true)}); err != nil {
		t.Fatal(err)
	}
	f.agent(bare, bareEnv, "uncovered")

	coverage, err := store.PolicyCoverage(ctx, control.AssignmentQuery{Scope: tenancy.Only(app.ID, bare.ID)})
	if err != nil {
		t.Fatalf("coverage: %v", err)
	}
	if len(coverage) != 4 {
		t.Fatalf("one item per environment, four here: %#v", coverage)
	}
	for _, item := range coverage {
		page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: item.ApplicationID, EnvironmentID: item.EnvironmentID})
		if err != nil {
			t.Fatal(err)
		}
		listed, counted := map[string]int{}, map[string]int{}
		for _, view := range page.Items {
			name := ""
			if view.Effective != nil {
				name = view.Effective.PolicyName
			}
			listed[name]++
		}
		for _, share := range item.Running {
			name := ""
			if share.Policy != nil {
				name = share.Policy.PolicyName
			}
			counted[name] = share.Agents
		}
		if item.Agents != page.Total || !maps.Equal(counted, listed) {
			t.Fatalf("environment %s: coverage counts %d agents as %v, the list %d as %v", item.EnvironmentID, item.Agents, counted, page.Total, listed)
		}
		var inForce, reportingOnly = "", 0
		switch item.EnvironmentID {
		case staging.ID:
			inForce, reportingOnly = own.ID, 2
		case production.ID, empty.ID:
			inForce = inherited.ID
		}
		if got := item.Assignment; (got == nil) != (inForce == "") || got != nil && got.ID != inForce {
			t.Fatalf("environment %s: assignment %#v is in force, want %q", item.EnvironmentID, got, inForce)
		}
		if item.ReportingOnly != reportingOnly {
			t.Fatalf("environment %s: %d agents only report, want %d", item.EnvironmentID, item.ReportingOnly, reportingOnly)
		}
	}

	one, err := store.PolicyCoverage(ctx, control.AssignmentQuery{Scope: tenancy.All(), ApplicationID: bare.ID})
	if err != nil || len(one) != 1 || one[0].EnvironmentID != bareEnv.ID {
		t.Fatalf("coverage of one application: %#v, %v", one, err)
	}
}

// assignmentHistoryListsEveryChange checks a scope's history: newest first,
// unassign rows included, superseded rows marked, restores linked.
func assignmentHistoryListsEveryChange(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, _ := f.application("History")
	policy := f.policy("History", "")
	scope := applicationScope(app)
	first := f.assign(full(scope, policy.ID, 1))
	f.assign(control.AssignmentDraft{Scope: scope, Action: control.UnassignPolicy})
	restored := f.assign(control.AssignmentDraft{Scope: scope, Action: control.RestoreAssignment, AssignmentID: new(first.ID)})
	f.assign(full(installation, policy.ID, 1))

	page, err := store.ListPolicyAssignmentHistory(ctx, control.AssignmentHistoryQuery{Scope: scope, Limit: 2})
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(page.Items) != 2 || page.Items[0].ID != restored.ID || page.Items[0].RestoredFrom != first.ID || page.Items[0].SupersededAt != nil || page.Items[1].Target != nil || page.Items[1].SupersededAt == nil || page.NextCursor == "" {
		t.Fatalf("first page: %#v", page)
	}
	before, err := control.ParseHistoryCursor(scope, page.NextCursor)
	if err != nil {
		t.Fatalf("cursor: %v", err)
	}
	rest, err := store.ListPolicyAssignmentHistory(ctx, control.AssignmentHistoryQuery{Scope: scope, Limit: 2, Before: before})
	if err != nil || len(rest.Items) != 1 || rest.Items[0].ID != first.ID || rest.Items[0].SupersededAt == nil || rest.NextCursor != "" {
		t.Fatalf("second page: %#v, %v", rest, err)
	}
	if rest.Items[0].Scope.ApplicationName != app.Name || rest.Items[0].Target.PolicyName != policy.Name || rest.Items[0].CreatedBy.ID != admin.User.ID {
		t.Fatalf("history rows carry names: %#v", rest.Items[0])
	}
	if _, err := control.ParseHistoryCursor(installation, page.NextCursor); err == nil {
		t.Fatal("a cursor of one scope paged another")
	}
}

// agentsResolveTheirAssignments checks what agents pull and report: nothing
// assigned is an empty document, a canary splits agents by bucket, and the
// views carry the effective policy and derived states.
func agentsResolveTheirAssignments(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Resolve")
	var agents []control.Agent
	for _, hostname := range []string{"r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"} {
		agents = append(agents, f.agent(app, env, hostname))
	}
	empty, err := store.GetAgentPolicy(ctx, agents[0].ID)
	if err != nil || empty.PolicyID != "" || empty.Version != 0 || len(empty.Rules) != 0 || empty.Config.Hardening != control.DefaultHardening() {
		t.Fatalf("nothing assigned: %#v, %v", empty, err)
	}
	page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID, PolicyStatuses: []string{control.PolicyUnassigned}})
	if err != nil || page.Total != len(agents) {
		t.Fatalf("unassigned filter: %d of %d, %v", page.Total, len(agents), err)
	}

	base, next := f.policy("Base", "", logRule("base")), f.policy("Next", "", logRule("next"))
	f.assign(full(installation, base.ID, 1))
	row := f.assign(canary(applicationScope(app), next.ID, 1, 50))
	for _, agent := range agents {
		want, rule, rollout := base, "base", control.RolloutBaseline
		if control.CanaryBucket(agent.ID) < 50 {
			want, rule, rollout = next, "next", control.RolloutCanary
		}
		document, err := store.GetAgentPolicy(ctx, agent.ID)
		if err != nil || document.PolicyID != want.ID || document.Version != 1 || len(document.Rules) != 1 || document.Rules[0].Name != rule || document.AssignedAt.IsZero() {
			t.Fatalf("agent %s in bucket %d pulled %#v, %v", agent.ID, control.CanaryBucket(agent.ID), document, err)
		}
		view, err := store.GetAgent(ctx, agent.ID)
		if err != nil || view.Effective == nil || view.Effective.PolicyID != want.ID || view.Effective.Rollout != rollout || view.Effective.AssignmentID != row.ID || view.Effective.ScopeKind != control.ScopeApplication || view.Effective.PolicyName != want.Name {
			t.Fatalf("agent %s view: %#v, %v", agent.ID, view.Effective, err)
		}
		heartbeat, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, "")
		if err != nil || heartbeat.Effective == nil || heartbeat.Effective.PolicyID != want.ID {
			t.Fatalf("heartbeat of %s: %#v, %v", agent.ID, heartbeat.Effective, err)
		}
	}
}

// agentViewsDeriveTheirStates checks the derived states and every filter of
// the agent list.
// fleetHealthSummarizesTheList checks that fleet health counts what
// ListAgents lists for the same query, by the states the views carry:
// online, outdated, and drift or refused. Ignored agents count only when the
// query includes them, and the query's filters narrow the counts as they
// narrow the list.
func fleetHealthSummarizesTheList(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	setMinimumAgentVersion(t, store, admin, "1.0.0")
	app, env := f.application("Health")
	policy := f.policy("Health", "")
	f.assign(full(applicationScope(app), policy.ID, 1))
	yes := true
	register := func(hostname string, version string, status string, state *control.AgentRuntimeState) control.Agent {
		agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: hostname, Runtime: "java", Version: version})
		if err != nil {
			t.Fatalf("register %s: %v", hostname, err)
		}
		if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, status, state); err != nil {
			t.Fatalf("heartbeat %s: %v", hostname, err)
		}
		return agent
	}
	register("synced", "1.4.0", "online", &control.AgentRuntimeState{InstalledPolicyID: policy.ID, InstalledPolicyVersion: 1})
	register("drifted", "0.9.0", "degraded", &control.AgentRuntimeState{InstalledPolicyID: policy.ID, InstalledPolicyVersion: 7})
	register("refused", "nightly", "offline", &control.AgentRuntimeState{ControlWriteRefused: &yes})
	ignored := register("ignored", "0.9.0", "online", &control.AgentRuntimeState{ControlWriteRefused: &yes})
	if _, err := store.UpdateAgent(admin.In(ctx), ignored.ID, control.AgentPatch{ExpectedRevision: ignored.Revision, Ignored: &yes}); err != nil {
		t.Fatalf("ignore: %v", err)
	}

	health, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID})
	if want := (control.FleetHealth{Total: 3, Online: 2, Offline: 1, Outdated: 1, Drift: 2}); err != nil || health != want {
		t.Fatalf("fleet health %+v, want %+v (%v)", health, want, err)
	}
	listed := func(query control.AgentQuery) int {
		t.Helper()
		query.ApplicationID = app.ID
		page, err := store.ListAgents(ctx, query)
		if err != nil {
			t.Fatalf("list %#v: %v", query, err)
		}
		return page.Total
	}
	if counted := (control.FleetHealth{
		Total:    listed(control.AgentQuery{Scope: tenancy.All()}),
		Online:   listed(control.AgentQuery{Scope: tenancy.All(), Connectivity: control.AgentOnline}),
		Offline:  listed(control.AgentQuery{Scope: tenancy.All(), Connectivity: control.AgentOffline}),
		Outdated: listed(control.AgentQuery{Scope: tenancy.All(), VersionStatuses: []string{control.VersionOutdated}}),
		Drift:    listed(control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyDrift, control.PolicyRefused}}),
	}); counted != health {
		t.Fatalf("fleet health %+v, the list's filters count %+v", health, counted)
	}
	all, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID, IncludeIgnored: true})
	if want := (control.FleetHealth{Total: 4, Online: 3, Offline: 1, Outdated: 2, Drift: 3}); err != nil || all != want {
		t.Fatalf("fleet health with the ignored agent %+v, want %+v (%v)", all, want, err)
	}
	drifting, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID, PolicyStatuses: []string{control.PolicyDrift}})
	if want := (control.FleetHealth{Total: 1, Online: 1, Outdated: 1, Drift: 1}); err != nil || drifting != want {
		t.Fatalf("fleet health of drifting agents %+v, want %+v (%v)", drifting, want, err)
	}
}

func agentViewsDeriveTheirStates(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	setMinimumAgentVersion(t, store, admin, "1.0.0")
	app, env := f.application("Views")
	policy := f.policy("Views", "")
	f.assign(full(applicationScope(app), policy.ID, 1))
	register := func(hostname string, version string) control.Agent {
		agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: hostname, Runtime: "java", Version: version})
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		return agent
	}
	synced, drifted, refused, silent := register("synced", "1.4.0"), register("drifted", "0.9.0"), register("refused", "nightly"), register("Silent", "1.4.0")
	report := func(agent control.Agent, status string, state *control.AgentRuntimeState) {
		if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, status, state); err != nil {
			t.Fatalf("heartbeat %s: %v", agent.Hostname, err)
		}
	}
	yes := true
	report(synced, "online", &control.AgentRuntimeState{InstalledPolicyID: policy.ID, InstalledPolicyVersion: 1})
	report(drifted, "degraded", &control.AgentRuntimeState{InstalledPolicyID: policy.ID, InstalledPolicyVersion: 7})
	report(refused, "offline", &control.AgentRuntimeState{ControlWriteRefused: &yes})

	views := map[string]control.AgentView{}
	page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, view := range page.Items {
		views[view.Hostname] = view
	}
	for hostname, want := range map[string][4]string{
		"synced":  {control.AgentOnline, "online", control.VersionCurrent, control.PolicyInSync},
		"drifted": {control.AgentOnline, "degraded", control.VersionOutdated, control.PolicyDrift},
		"refused": {control.AgentOffline, "offline", control.VersionUnknown, control.PolicyRefused},
		"Silent":  {control.AgentOnline, "online", control.VersionCurrent, control.PolicyNotReported},
	} {
		view := views[hostname]
		if got := [4]string{view.Connectivity, view.Status, view.VersionStatus, view.PolicyStatus}; got != want {
			t.Fatalf("%s: got %v, want %v", hostname, got, want)
		}
	}
	if got := views["drifted"].Installed; got == nil || *got != (control.PolicyRef{PolicyID: policy.ID, PolicyName: policy.Name, Version: 7}) {
		t.Fatalf("the installed policy is named: %#v", got)
	}
	if got := views["Silent"].Installed; got != nil {
		t.Fatalf("nothing reported, nothing installed: %#v", got)
	}
	// An agent may report any id: one of another application's policies is not
	// named to the people of this one.
	elsewhere, _ := f.application("Elsewhere")
	foreign := f.policy("Foreign", elsewhere.ID)
	report(silent, "online", &control.AgentRuntimeState{InstalledPolicyID: foreign.ID, InstalledPolicyVersion: 1})
	if view, err := store.GetAgent(ctx, silent.ID); err != nil || view.Installed == nil || view.Installed.PolicyID != foreign.ID || view.Installed.PolicyName != "" {
		t.Fatalf("another application's policy keeps its name to itself: %#v, %v", view.Installed, err)
	}
	report(silent, "online", &control.AgentRuntimeState{DaemonVersion: "1.4.0"})
	if view, err := store.GetAgent(ctx, silent.ID); err != nil || view.PolicyStatus != control.PolicyNotReported {
		t.Fatalf("a report without an installed policy is not out of sync: %q, %v", view.PolicyStatus, err)
	}
	if page.Items[len(page.Items)-1].Hostname != "refused" {
		t.Fatalf("offline agents sort last: %#v", page.Items)
	}
	for label, tc := range map[string]struct {
		query control.AgentQuery
		want  []string
	}{
		"policy statuses":    {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyDrift, control.PolicyRefused}}, []string{"drifted", "refused"}},
		"in sync":            {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyInSync}}, []string{"synced"}},
		"not reported":       {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyNotReported}}, []string{"Silent"}},
		"in sync or neither": {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyInSync, control.PolicyNotReported}}, []string{"Silent", "synced"}},
		"no agent has none":  {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyUnassigned}}, nil},
		"version statuses":   {control.AgentQuery{Scope: tenancy.All(), VersionStatuses: []string{control.VersionUnknown}}, []string{"refused"}},
		"connectivity":       {control.AgentQuery{Scope: tenancy.All(), Connectivity: control.AgentOffline}, []string{"refused"}},
		"search":             {control.AgentQuery{Scope: tenancy.All(), Search: "SIL"}, []string{"Silent"}},
		"page":               {control.AgentQuery{Scope: tenancy.All(), Limit: 2, Offset: 1}, []string{"Silent", "synced"}},
	} {
		tc.query.ApplicationID = app.ID
		page, err := store.ListAgents(ctx, tc.query)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		var got []string
		for _, view := range page.Items {
			got = append(got, view.Hostname)
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("%s: got %v, want %v", label, got, tc.want)
		}
	}

	bare, bareEnv := f.application("Bare")
	f.agent(bare, bareEnv, "bare")
	for label, tc := range map[string]struct {
		query control.AgentQuery
		want  []string
	}{
		"unassigned":                       {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyUnassigned}}, []string{"bare"}},
		"unassigned is not in sync":        {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyInSync}}, []string{"synced"}},
		"unassigned with drift or refused": {control.AgentQuery{Scope: tenancy.All(), PolicyStatuses: []string{control.PolicyUnassigned, control.PolicyDrift}}, []string{"bare", "drifted"}},
	} {
		tc.query.ApplicationID = ""
		page, err := store.ListAgents(ctx, tc.query)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		var got []string
		for _, view := range page.Items {
			if view.ApplicationID == app.ID || view.ApplicationID == bare.ID {
				got = append(got, view.Hostname)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("%s: got %v, want %v", label, got, tc.want)
		}
	}

	alias, no := "Primary", false
	view, err := store.UpdateAgent(admin.In(ctx), silent.ID, control.AgentPatch{ExpectedRevision: silent.Revision, Alias: &alias, Ignored: &yes})
	if err != nil || view.Alias != "Primary" || view.IgnoredAt.IsZero() {
		t.Fatalf("update agent: %#v, %v", view, err)
	}
	page, _ = store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID})
	if page.Total != 3 {
		t.Fatalf("ignored agents are left out by default: %d", page.Total)
	}
	if view, err = store.UpdateAgent(admin.In(ctx), silent.ID, control.AgentPatch{ExpectedRevision: view.Revision, Ignored: &no}); err != nil || !view.IgnoredAt.IsZero() {
		t.Fatalf("stop ignoring: %#v, %v", view, err)
	}

	_, err = store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), synced.ID, "sleeping")
	requireField(t, "unknown heartbeat status", err, "/status", control.FieldInvalidFormat)
	if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), "agt_missing", "online"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("heartbeat of a missing agent: %v", err)
	}
}

// reportedStatusesMeanOneThing checks that a heartbeat's status means the same
// to every read: padded, upper-case and vertical-tab-wrapped reports are kept
// as sent and derive the agent views' connectivity, the overview counts as
// online exactly the agents the connectivity filter does, and an empty
// report is recorded as online.
func reportedStatusesMeanOneThing(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Statuses")
	want := map[string]struct{ recorded, connectivity string }{
		"":             {"online", control.AgentOnline},
		" ONLINE ":     {" ONLINE ", control.AgentOnline},
		"Degraded":     {"Degraded", control.AgentOnline},
		"\vOFFLINE\v":  {"\vOFFLINE\v", control.AgentOffline},
		"\tdisabled\f": {"\tdisabled\f", control.AgentOnline},
	}
	online := 0
	for reported, expected := range want {
		agent := f.agent(app, env, fmt.Sprintf("status-%q", reported))
		if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, reported); err != nil {
			t.Fatalf("heartbeat %q: %v", reported, err)
		}
		view, err := store.GetAgent(ctx, agent.ID)
		if err != nil || view.Status != expected.recorded || view.Connectivity != expected.connectivity {
			t.Fatalf("heartbeat %q: recorded %q connectivity %q, want %q %q (%v)", reported, view.Status, view.Connectivity, expected.recorded, expected.connectivity, err)
		}
		if expected.connectivity == control.AgentOnline {
			online++
		}
	}
	page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID, Connectivity: control.AgentOnline})
	if err != nil || page.Total != online {
		t.Fatalf("connectivity filter: %d online, want %d (%v)", page.Total, online, err)
	}
	health, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID})
	if err != nil || health.Online != online {
		t.Fatalf("fleet health: %d online, want %d as the connectivity filter counts (%v)", health.Online, online, err)
	}
	for _, refused := range []string{"vofflinev", "onl\u0130ne", "\u00a0online", "  "} {
		agent := f.agent(app, env, fmt.Sprintf("refused-%q", refused))
		_, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, refused)
		requireField(t, fmt.Sprintf("heartbeat %q", refused), err, "/status", control.FieldInvalidFormat)
	}
}

// corruption makes a stored version unusable in a way no write can, so tests
// can see what reads and changes do with an assignment that names it.
type corruption func(policyID string, version int)

// TestPostgresStoreInconsistentAssignmentsAreUnavailable checks what the store
// does when a stored assignment names a version that holds no rules or no
// longer exists, on either side of a canary. Every read is unavailable for each
// agent, whatever its canary bucket, and never answers with a guess; a
// heartbeat is still recorded. A change that would copy the broken reference or
// make it decide more agents is refused alike in preview and apply. A valid
// full replacement, or unassigning the broken row, repairs it.
func TestPostgresStoreInconsistentAssignmentsAreUnavailable(t *testing.T) {
	store, admin := openScratchStore(t)
	exec := func(statement string, args ...any) {
		if _, err := store.db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A version can only go missing once the foreign keys that protect it are
	// gone, which only this scratch schema allows.
	exec(`DO $$
	DECLARE fk record;
	BEGIN
		FOR fk IN SELECT conname FROM pg_constraint
			WHERE conrelid = 'policy_assignments'::regclass AND confrelid = 'policy_versions'::regclass LOOP
			EXECUTE format('ALTER TABLE policy_assignments DROP CONSTRAINT %I', fk.conname);
		END LOOP;
	END $$`)
	corruptions := map[string]corruption{
		"emptied": func(policyID string, version int) {
			exec(`UPDATE policy_versions SET rules = '[]', rule_count = 0 WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
		"deleted": func(policyID string, version int) {
			exec(`DELETE FROM policy_versions WHERE policy_id = $1 AND version = $2`, policyID, version)
		},
	}
	f := newFleet(t, store, admin)
	ctx := t.Context()
	seen, refused := 7, true
	reported := &control.AgentRuntimeState{InstalledPolicyID: "pol_seen", InstalledPolicyVersion: seen, ControlWriteRefused: &refused}
	kinds := slices.Sorted(maps.Keys(corruptions))
	for _, kind := range kinds {
		for _, side := range []string{"baseline", "target"} {
			what := side + " " + kind
			app, env := f.application("Broken " + what)
			canaryEnv := f.environment(app, "canary")
			target, baseline := f.policy("Target", "", logRule("target")), f.policy("Baseline", "", logRule("baseline"))
			f.assign(full(applicationScope(app), baseline.ID, 1))
			f.assign(canary(environmentScope(canaryEnv), target.ID, 1, 50))
			var inTarget, inBaseline *control.Agent
			for i := 0; (inTarget == nil || inBaseline == nil) && i < 64; i++ {
				agent := f.agent(app, canaryEnv, fmt.Sprintf("broken-%d", i))
				if control.CanaryBucket(agent.ID) < 50 && inTarget == nil {
					inTarget = &agent
				} else if control.CanaryBucket(agent.ID) >= 50 && inBaseline == nil {
					inBaseline = &agent
				}
			}
			if inTarget == nil || inBaseline == nil {
				t.Fatal("no agent fell in each bucket")
			}

			// An ignored agent, and on the target side a consistent agent that
			// sorts onto the first page, show that the filters narrow the
			// agents before they are resolved, and that an inconsistent agent
			// fails a read whatever page it would be on.
			ignored := f.agent(app, canaryEnv, "ignored-"+kind)
			yes := true
			if _, err := store.UpdateAgent(admin.In(ctx), ignored.ID, control.AgentPatch{ExpectedRevision: ignored.Revision, Ignored: &yes}); err != nil {
				t.Fatalf("%s: ignore: %v", what, err)
			}
			if side == "target" {
				f.agent(app, env, "aaa-consistent")
			}
			broken := map[string]string{"baseline": baseline.ID, "target": target.ID}[side]
			corruptions[kind](broken, 1)
			for label, query := range map[string]control.AgentQuery{
				"ignored agents left out":    {Search: "ignored-"},
				"another environment":        {EnvironmentID: f.environment(app, "empty").ID},
				"a search matching none":     {Search: "no such agent"},
				"connectivity matching none": {Connectivity: control.AgentOffline},
				"a version status of none":   {VersionStatuses: []string{control.VersionOutdated}},
			} {
				query.Scope, query.ApplicationID = tenancy.All(), app.ID
				if _, err := store.ListAgents(ctx, query); err != nil {
					t.Fatalf("%s: %s narrows the inconsistent agents away: %v", what, label, err)
				}
			}
			for label, query := range map[string]control.AgentQuery{
				"ignored agents included": {Search: "ignored-", IncludeIgnored: true},
				"a policy status":         {PolicyStatuses: []string{control.PolicyInSync}},
				"the first page":          {Limit: 1},
			} {
				query.Scope, query.ApplicationID = tenancy.All(), app.ID
				if _, err := store.ListAgents(ctx, query); !errors.Is(err, control.ErrInconsistentAssignment) {
					t.Fatalf("%s: %s: expected the inconsistency, got %v", what, label, err)
				}
			}
			audits := func() int {
				logs := storetest.AuditLogs(t, store, control.AuditFilter{})
				return len(logs)
			}
			before, alias := audits(), "renamed"
			if _, err := store.UpdateAgent(admin.In(ctx), inTarget.ID, control.AgentPatch{ExpectedRevision: inTarget.Revision, Alias: &alias}); !errors.Is(err, control.ErrInconsistentAssignment) || audits() != before {
				t.Fatalf("%s: renaming an inconsistent agent must change and audit nothing: %v, %d audits after %d", what, err, audits(), before)
			}
			for _, agent := range []*control.Agent{inTarget, inBaseline} {
				label := fmt.Sprintf("%s, agent in bucket %d", what, control.CanaryBucket(agent.ID))
				if _, err := store.GetAgentPolicy(ctx, agent.ID); !errors.Is(err, control.ErrInconsistentAssignment) {
					t.Fatalf("%s: pull: %v", label, err)
				}
				if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, " Degraded ", reported); !errors.Is(err, control.ErrInconsistentAssignment) {
					t.Fatalf("%s: heartbeat: %v", label, err)
				}
				if _, err := store.GetAgent(ctx, agent.ID); !errors.Is(err, control.ErrInconsistentAssignment) {
					t.Fatalf("%s: view: %v", label, err)
				}
			}
			if _, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID}); !errors.Is(err, control.ErrInconsistentAssignment) {
				t.Fatalf("%s: list: %v", what, err)
			}

			refusals := map[string]control.AssignmentDraft{
				"a new percentage of the broken canary": canary(environmentScope(canaryEnv), target.ID, 1, 30),
			}
			if side == "baseline" {
				refusals["a canary over the broken full assignment"] = canary(environmentScope(env), target.ID, 1, 50)
				refusals["unassigning onto the broken full assignment"] = control.AssignmentDraft{Scope: environmentScope(canaryEnv), Action: control.UnassignPolicy}
			}
			for label, draft := range refusals {
				prepared := f.revision()
				_, previewErr := store.PreviewPolicyAssignment(ctx, draft)
				_, applyErr := store.ChangePolicyAssignment(admin.In(ctx), draft, prepared)
				if previewErr == nil || applyErr == nil || previewErr.Error() != applyErr.Error() || f.revision() != prepared {
					t.Fatalf("%s: %s must be refused alike: preview %v, apply %v, revision %d after %d", what, label, previewErr, applyErr, f.revision(), prepared)
				}
				if side == "baseline" && !errors.Is(applyErr, control.ErrInconsistentAssignment) {
					t.Fatalf("%s: %s: expected the inconsistency, got %v", what, label, applyErr)
				}
			}

			if side == "baseline" {
				// The full assignment is replaced; the canary that captured it
				// is then unassigned onto the replacement.
				f.assign(full(applicationScope(app), f.policy("Repair", "").ID, 1))
				f.assign(control.AssignmentDraft{Scope: environmentScope(canaryEnv), Action: control.UnassignPolicy})
			} else {
				f.assign(full(environmentScope(canaryEnv), baseline.ID, 1))
			}
			for _, agent := range []*control.Agent{inTarget, inBaseline} {
				view, err := store.GetAgent(ctx, agent.ID)
				if err != nil {
					t.Fatalf("%s: after the repair: %v", what, err)
				}
				if view.Alias != "" {
					t.Fatalf("%s: the refused rename was stored: %q", what, view.Alias)
				}
				if view.Status != " Degraded " || view.RuntimeState == nil || view.RuntimeState.InstalledPolicyID != "pol_seen" ||
					view.RuntimeState.InstalledPolicyVersion != seen || view.PolicyStatus != control.PolicyRefused {
					t.Fatalf("%s: the heartbeat sent while inconsistent was not recorded: status %q, state %#v, policy status %q", what, view.Status, view.RuntimeState, view.PolicyStatus)
				}
			}
		}
	}
}

// archivingAdvancesTheAssignmentRevision checks that archiving a policy
// stales a change prepared before it, since it changes what may be assigned.
func archivingAdvancesTheAssignmentRevision(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	keep, retire := f.policy("Keep", ""), f.policy("Retire", "")
	// The change is prepared as the console prepares it, from a preview of
	// assigning the very policy that is archived next: applying it must
	// report the staleness, not the archive it would only learn of by
	// reading past the revision.
	assignRetired := full(installation, retire.ID, 1)
	preview, err := store.PreviewPolicyAssignment(ctx, assignRetired)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	prepared := preview.Revision
	if _, err := setArchived(t, store, admin, retire.ID, true); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if got := f.revision(); got != prepared+1 {
		t.Fatalf("archiving must advance the revision to %d, got %d", prepared+1, got)
	}
	var conflict control.ConflictError
	for label, draft := range map[string]control.AssignmentDraft{"the archived policy": assignRetired, "another policy": full(installation, keep.ID, 1)} {
		_, err = store.ChangePolicyAssignment(admin.In(ctx), draft, prepared)
		if !errors.As(err, &conflict) || conflict.Field != "/expected_revision" {
			t.Fatalf("assigning %s, prepared before the archive, must be stale, got %v", label, err)
		}
	}
	if _, err := store.PreviewPolicyAssignment(ctx, assignRetired); err == nil {
		t.Fatal("a preview after the archive must refuse the archived policy")
	}
	if _, err := setArchived(t, store, admin, retire.ID, true); err != nil || f.revision() != prepared+1 {
		t.Fatalf("archiving an archived policy changes nothing: revision %d, %v", f.revision(), err)
	}
	if _, err := store.ChangePolicyAssignment(admin.In(ctx), full(installation, keep.ID, 1), prepared+1); err != nil {
		t.Fatalf("a change prepared after the archive: %v", err)
	}
}

// agentsAreRegisteredAndDeletedWithTheirDefaults checks what registering fills
// in, that an empty runtime report is none, and that deleting an agent leaves
// no finding of it and no dependency that names it.
func agentsAreRegisteredAndDeletedWithTheirDefaults(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Defaults")
	policy := f.policy("Defaults", "")
	f.assign(full(applicationScope(app), policy.ID, 1))
	agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "defaults", Version: "1.4.0"})
	if err != nil || agent.Runtime != control.DefaultAgentRuntime || agent.Status != "online" {
		t.Fatalf("an agent that names no runtime runs java and starts online: %#v, %v", agent, err)
	}
	if stored, err := store.GetAgent(ctx, agent.ID); err != nil || stored.Runtime != control.DefaultAgentRuntime {
		t.Fatalf("the stored agent carries the default runtime: %#v, %v", stored, err)
	}
	if _, err := store.HeartbeatAgent(storetest.AsAgentOf(t, store, app), agent.ID, "online", &control.AgentRuntimeState{}); err != nil {
		t.Fatalf("heartbeat with an empty report: %v", err)
	}
	view, err := store.GetAgent(ctx, agent.ID)
	if err != nil || view.RuntimeState != nil || view.PolicyStatus != control.PolicyNotReported {
		t.Fatalf("an empty report is none: state %#v status %q, %v", view.RuntimeState, view.PolicyStatus, err)
	}

	if _, err := store.IngestDependency(storetest.AsAgentOf(t, store, app), control.Dependency{ApplicationID: app.ID, AgentID: agent.ID, Name: "left-pad", Version: "1.0.0", Ecosystem: "npm"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestBaselineFinding(storetest.AsAgentOf(t, store, app), control.BaselineFinding{ApplicationID: app.ID, EnvironmentID: env.ID, AgentID: agent.ID, CheckID: "tls", Title: "TLS", Severity: "high", Status: "failed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DeleteAgents(admin.In(ctx), []string{agent.ID}); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	dependencies, err := store.ListDependencies(admin.In(ctx), control.DependencyQuery{ApplicationID: app.ID})
	if err != nil || len(dependencies.Items) != 1 || dependencies.Items[0].AgentID != "" {
		t.Fatalf("the dependency stays and forgets its agent: %#v, %v", dependencies, err)
	}
	findings, err := store.ListBaselineFindings(admin.In(ctx), control.BaselineFindingQuery{ApplicationID: app.ID})
	if err != nil || len(findings.Items) != 0 {
		t.Fatalf("a deleted agent's findings are deleted with it: %#v, %v", findings, err)
	}
}

// ruleIDsAreCheckedAsStored checks that uniqueness and the size budget are
// decided on the rules as stored, with their minted ids.
func ruleIDsAreCheckedAsStored(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	policy := f.policy("Minted", "", logRule("minted"))
	minted := f.version(policy.ID, logRule("minted two"))

	// The first rule is minted the id version 2's first rule got, because it
	// has the same content at the same position.
	explicit := logRule("explicit")
	explicit.ID = minted.Rules[0].ID
	_, _, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, []control.Rule{logRule("minted two"), explicit}, "", 2)
	requireField(t, "an explicit id equal to a minted one", err, "/rules/1/id", control.FieldConflict)
	validation := control.ValidateRules([]control.Rule{explicit, explicit})
	if validation.Valid || validation.Problems[0].Path != "/rules/1/id" {
		t.Fatalf("explicit duplicates: %#v", validation)
	}

	encodedSize := func(blankIDs bool) int {
		rule := logRule("padded")
		rule.Description = ""
		if !blankIDs {
			rule.ID = "rul_0123456789abcdef"
		}
		encoded, _ := json.Marshal(control.NormalizeRules([]control.Rule{rule}))
		return len(encoded)
	}
	withDescription := func(size int) []control.Rule {
		rule := logRule("padded")
		rule.Description = strings.Repeat("x", control.MaxEncodedRulesBytes-encodedSize(false)+size)
		return []control.Rule{rule}
	}
	for label, tc := range map[string]struct {
		over  int
		valid bool
	}{"exactly the budget as stored": {0, true}, "over the budget only as stored": {1, false}, "under the budget as stored": {-1, true}} {
		rules := withDescription(tc.over)
		validation := control.ValidateRules(rules)
		_, _, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, rules, label, latest(t, store, policy.ID))
		if validation.Valid != tc.valid || (err == nil) != tc.valid {
			t.Fatalf("%s: validator says %v, store says %v", label, validation, err)
		}
		if !tc.valid {
			requireField(t, label, err, "/rules", control.FieldTooLong)
		}
	}
}

// rulesFitTheControlFileTheyAreInstalledIn checks that a version is stored only
// when every daemon can install it: the daemon writes the policy into a control
// file as a JSON string, where each quote and backslash costs a byte more, and
// the agents ignore a file over 1 MiB. The budget is decided on the rules as
// stored, at the byte, and by what the rules cost there, not by their length.
func rulesFitTheControlFileTheyAreInstalledIn(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	policy := f.policy("Installed", "", logRule("installed"))

	encoded := func(rule control.Rule) []byte {
		rule.ID = "rul_0123456789abcdef" // the length of a minted id
		encoded, err := json.Marshal(control.NormalizeRules([]control.Rule{rule}))
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	// A rule whose description is `unit` repeated, then plain padding, so that
	// the rules cost exactly target bytes in the control file.
	costing := func(unit string, target int) control.Rule {
		rule := logRule("padded")
		rule.Description = ""
		base := control.EscapedRulesBytes(encoded(rule))
		perUnit := control.EscapedRulesBytes(encoded(withDescription(rule, unit))) - base
		rule.Description = strings.Repeat(unit, (target-base)/perUnit) + strings.Repeat("x", (target-base)%perUnit)
		if cost := control.EscapedRulesBytes(encoded(rule)); cost != target {
			t.Fatalf("padding %q to %d bytes gave %d", unit, target, cost)
		}
		return rule
	}
	create := func(label string, rule control.Rule, valid bool) {
		t.Helper()
		rules := []control.Rule{rule}
		if len(encoded(rule)) > control.MaxEncodedRulesBytes {
			t.Fatalf("%s: the rules are over the length budget, which would refuse them for another reason", label)
		}
		validation := control.ValidateRules(rules)
		_, _, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, rules, label, latest(t, store, policy.ID))
		if validation.Valid != valid || (err == nil) != valid {
			t.Fatalf("%s: validator says %v, store says %v, want valid=%v", label, validation, err, valid)
		}
		if !valid {
			requireField(t, label, err, "/rules", control.FieldTooLong)
		}
	}

	for _, unit := range []struct{ name, text string }{{"backslashes", `\`}, {"quotes", `"`}} {
		create(unit.name+" costing exactly the budget", costing(unit.text, control.MaxEscapedRulesBytes), true)
		create(unit.name+" costing one byte over", costing(unit.text, control.MaxEscapedRulesBytes+1), false)
	}

	// The same length in plain text costs half as much and is accepted.
	refused := costing(`\`, control.MaxEscapedRulesBytes+1)
	plain := withDescription(refused, "")
	plain.Description = strings.Repeat("x", len(encoded(refused))-len(encoded(plain)))
	create("plain text as long as the refused backslashes", plain, true)
}

func withDescription(rule control.Rule, description string) control.Rule {
	rule.Description = description
	return rule
}

// storedRulesAndMetadataAreNeverShared checks that nothing a caller submits or
// receives aliases what the store holds: mutating either leaves the stored
// rules, their digest and the metadata unchanged.
func storedRulesAndMetadataAreNeverShared(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Shared")
	yes := true
	rule := logRule("shared")
	rule.Tags, rule.OutsideRequest = []string{"one"}, &yes
	rule.Type, rule.When = "declarative", []declarative.Predicate{{Field: "arg", Op: "contains", Value: "x"}}
	rule.Expression = ""
	submitted := []control.Rule{rule}
	policy, err := store.CreatePolicy(admin.In(ctx), control.PolicyDraft{Name: "Shared " + control.NewID("pol"), ApplicationID: app.ID, Rules: submitted})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	mutate := func(rules []control.Rule) {
		rules[0].Tags[0], rules[0].When[0].Value, *rules[0].OutsideRequest = "changed", "changed", false
	}
	mutate(submitted)

	unchanged := func(label string, rules []control.Rule) {
		t.Helper()
		if rules[0].Tags[0] != "one" || rules[0].When[0].Value != "x" || !*rules[0].OutsideRequest {
			t.Fatalf("%s: stored rules changed: %#v", label, rules[0])
		}
	}
	stored, err := store.GetPolicyVersion(ctx, policy.ID, 1)
	if err != nil {
		t.Fatalf("get version: %v", err)
	}
	unchanged("after mutating the submitted rules", stored.Rules)
	mutate(stored.Rules)
	again, _ := store.GetPolicyVersion(ctx, policy.ID, 1)
	unchanged("after mutating a returned version", again.Rules)
	existing, created, err := store.CreatePolicyVersion(admin.In(ctx), policy.ID, again.Rules, "", 1)
	if err != nil || created || existing.Version != 1 {
		t.Fatalf("the stored rules still digest to version 1: %d created=%v, %v", existing.Version, created, err)
	}
	mutate(existing.Rules)

	f.assign(full(applicationScope(app), policy.ID, 1))
	agent := f.agent(app, env, "shared-1")
	pulled, err := store.GetAgentPolicy(ctx, agent.ID)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	unchanged("pulled", pulled.Rules)
	mutate(pulled.Rules)
	pulledAgain, _ := store.GetAgentPolicy(ctx, agent.ID)
	unchanged("pulled after mutating a pull", pulledAgain.Rules)

	archivedPolicy, err := setArchived(t, store, admin, f.policy("To archive", "").ID, true)
	if err != nil || archivedPolicy.ArchivedAt == nil {
		t.Fatalf("archive: %#v, %v", archivedPolicy, err)
	}
	stamp := *archivedPolicy.ArchivedAt
	*archivedPolicy.ArchivedAt = stamp.AddDate(-1, 0, 0)
	fetched, _ := store.GetPolicy(ctx, archivedPolicy.ID)
	if !fetched.ArchivedAt.Equal(stamp) {
		t.Fatalf("archived_at changed through a returned value: %v, want %v", fetched.ArchivedAt, stamp)
	}

	f.assign(control.AssignmentDraft{Scope: applicationScope(app), Action: control.UnassignPolicy})
	history, err := store.ListPolicyAssignmentHistory(ctx, control.AssignmentHistoryQuery{Scope: applicationScope(app), Limit: 5})
	if err != nil || len(history.Items) != 2 || history.Items[1].SupersededAt == nil {
		t.Fatalf("history: %#v, %v", history, err)
	}
	superseded := *history.Items[1].SupersededAt
	*history.Items[1].SupersededAt = superseded.AddDate(-1, 0, 0)
	history.Items[1].Target.Version = 99
	history, _ = store.ListPolicyAssignmentHistory(ctx, control.AssignmentHistoryQuery{Scope: applicationScope(app), Limit: 5})
	if !history.Items[1].SupersededAt.Equal(superseded) || history.Items[1].Target.Version != 1 {
		t.Fatalf("an assignment changed through a returned value: %#v", history.Items[1])
	}
}

// TestPostgresStoreFleet runs each check above on a store of its own.
func TestPostgresStoreFleet(t *testing.T) {
	for name, check := range map[string]func(t *testing.T, store control.Store, admin storetest.Actor){
		"AgentsOfDeletedApplicationsAreGone":             agentsOfDeletedApplicationsAreGone,
		"PolicyVersionsAreImmutableAndShared":            policyVersionsAreImmutableAndShared,
		"ConcurrentIdenticalVersionsAllocateOnce":        concurrentIdenticalVersionsAllocateOnce,
		"PoliciesAreVisibleByScope":                      policiesAreVisibleByScope,
		"AssignmentChangesSerializeOnOneRevision":        assignmentChangesSerializeOnOneRevision,
		"CanaryAssignmentsFollowTheTreeRules":            canaryAssignmentsFollowTheTreeRules,
		"OnlyAssignablePoliciesAreAssigned":              onlyAssignablePoliciesAreAssigned,
		"PreviewCountsTheBlastRadius":                    previewCountsTheBlastRadius,
		"CoverageCountsWhatAgentsRun":                    coverageCountsWhatAgentsRun,
		"AssignmentHistoryListsEveryChange":              assignmentHistoryListsEveryChange,
		"AgentsResolveTheirAssignments":                  agentsResolveTheirAssignments,
		"AgentViewsDeriveTheirStates":                    agentViewsDeriveTheirStates,
		"RuleIDsAreCheckedAsStored":                      ruleIDsAreCheckedAsStored,
		"RulesFitTheControlFileTheyAreInstalledIn":       rulesFitTheControlFileTheyAreInstalledIn,
		"StoredRulesAndMetadataAreNeverShared":           storedRulesAndMetadataAreNeverShared,
		"ArchivingAdvancesTheAssignmentRevision":         archivingAdvancesTheAssignmentRevision,
		"AgentsAreRegisteredAndDeletedWithTheirDefaults": agentsAreRegisteredAndDeletedWithTheirDefaults,
		"ReportedStatusesMeanOneThing":                   reportedStatusesMeanOneThing,
		"AgentSearchAndOrderFollowGo":                    agentSearchAndOrderFollowGo,
		"VersionStatusesFollowPrecedence":                versionStatusesFollowPrecedence,
		"AgentStatusGroupsCountTheViews":                 agentStatusGroupsCountTheViews,
		"FleetHealthSummarizesTheList":                   fleetHealthSummarizesTheList,
		"RegistrationStoresOnlyWhatItRegisters":          registrationStoresOnlyWhatItRegisters,
	} {
		t.Run(name, func(t *testing.T) {
			store, admin := openScratchStore(t)
			check(t, store, admin)
		})
	}
}

// setMinimumAgentVersion sets the version agents are compared with. An
// installation has none until an administrator sets one, and then every
// agent's version status is unknown.
func setMinimumAgentVersion(t *testing.T, store control.Store, admin storetest.Actor, version string) {
	t.Helper()
	change := control.SystemSettingsChange{ExpectedRevision: systemSettingsNow(t, store).Revision, AgentMinimumVersion: control.SettingChange{Set: &version}}
	if _, err := store.UpdateSystemSettings(admin.In(t.Context()), change); err != nil {
		t.Fatalf("minimum version: %v", err)
	}
}

// TestPostgresStoreAgentRegistrationNeedsEnvironment checks that a registration
// without an environment is invalid input naming /environment_id, while one
// naming an environment that does not exist is not found.
func TestPostgresStoreAgentRegistrationNeedsEnvironment(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Registry " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	agent := control.Agent{Hostname: "worker-1", Version: "1.0.0"}

	_, err = storetest.RegisterAgent(ctx, store, app.ID, app.Secret, agent)
	var validation control.ValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("missing environment: expected a ValidationError, got %v", err)
	}
	want := []control.FieldError{{Path: "/environment_id", Code: control.FieldRequired, Message: "is required"}}
	if !reflect.DeepEqual(validation.Fields, want) {
		t.Fatalf("missing environment: expected fields %#v, got %#v", want, validation.Fields)
	}

	agent.EnvironmentID = "env_missing"
	_, err = storetest.RegisterAgent(ctx, store, app.ID, app.Secret, agent)
	if !errors.Is(err, control.ErrNotFound) || errors.Is(err, control.ErrInvalid) {
		t.Fatalf("unknown environment: expected ErrNotFound, got %v", err)
	}
}

// registrationStoresOnlyWhatItRegisters checks that a registration keeps the
// members it states (environment, host name, runtime, version) and takes
// everything else from the server, whatever the caller's value held, and that
// the caller's value is never the stored one: a runtime state pointer the
// caller keeps and changes afterwards reaches no agent.
func registrationStoresOnlyWhatItRegisters(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Registered")
	state := &control.AgentRuntimeState{InstalledPolicyID: "pol_caller"}
	input := control.Agent{
		ID: "agt_chosen", EnvironmentID: env.ID, Hostname: "host-1", Runtime: "java", Version: "1.4.0",
		Alias: "caller alias", Status: "disabled", LastSeenAt: time.Unix(1, 0), RegisteredAt: time.Unix(1, 0), IgnoredAt: time.Unix(1, 0), RuntimeState: state,
	}
	registered, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, input)
	if err != nil {
		t.Fatal(err)
	}
	state.InstalledPolicyID = "pol_changed_afterwards"
	for label, agent := range map[string]control.Agent{"returned": registered, "stored": viewAgent(t, store, registered.ID)} {
		if agent.ID == "agt_chosen" || agent.Alias != "" || agent.Status != "online" || !agent.IgnoredAt.IsZero() || agent.RuntimeState != nil ||
			agent.LastSeenAt.Year() < 2000 || agent.RegisteredAt.Year() < 2000 || agent.Hostname != "host-1" || agent.Runtime != "java" || agent.Version != "1.4.0" {
			t.Fatalf("the %s agent took server-owned members from the caller: %#v", label, agent)
		}
	}
}

func viewAgent(t *testing.T, store control.Store, agentID string) control.Agent {
	t.Helper()
	view, err := store.GetAgent(t.Context(), agentID)
	if err != nil {
		t.Fatal(err)
	}
	return view.Agent
}

// TestPostgresStoreAgentsResolveTheInstallationPolicy checks that agents of two
// applications, registering, heartbeating and pulling at once, each resolve the
// installation-wide policy; that credentials naming an agent the installation
// does not hold answer agent_not_found, never the plain not-found the daemon
// reads as a withdrawn policy; and that every fleet count agrees with the list
// and leaves out the agents of a deleted application.
func TestPostgresStoreAgentsResolveTheInstallationPolicy(t *testing.T) {
	store, admin := openScratchStore(t)
	f := newFleet(t, store, admin)
	policy := f.policy("Installation", "")
	f.assign(full(control.PolicyScope{Kind: control.ScopeInstallation}, policy.ID, 1))
	type tenant struct {
		app control.Application
		env control.Environment
	}
	var tenants [2]tenant
	for i := range tenants {
		tenants[i].app, tenants[i].env = f.application(fmt.Sprintf("Tenant %d", i))
	}

	agents := [2][]control.Agent{}
	reporting := [2]context.Context{storetest.AsAgentOf(t, store, tenants[0].app), storetest.AsAgentOf(t, store, tenants[1].app)}
	var wg sync.WaitGroup
	errs := make(chan error, 2*8)
	for i, tn := range tenants {
		wg.Go(func() {
			for n := range 8 {
				agent, err := storetest.RegisterAgent(t.Context(), store, tn.app.ID, tn.app.Secret, control.Agent{EnvironmentID: tn.env.ID, Hostname: fmt.Sprintf("tenant-%d-%d", i, n), Version: "1.4.0"})
				if err != nil {
					errs <- fmt.Errorf("tenant %d: register: %w", i, err)
					return
				}
				beat, err := store.HeartbeatAgent(reporting[i], agent.ID, "online")
				if err != nil {
					errs <- fmt.Errorf("tenant %d: heartbeat: %w", i, err)
					return
				}
				pulled, err := store.GetAgentPolicy(t.Context(), agent.ID)
				if err != nil {
					errs <- fmt.Errorf("tenant %d: pull: %w", i, err)
					return
				}
				for what, got := range map[string]string{"registration": effectiveID(agent.Effective), "heartbeat": effectiveID(beat.Effective), "pull": pulled.PolicyID} {
					if got != policy.ID {
						errs <- fmt.Errorf("tenant %d: %s resolved %q, want the installation's %q", i, what, got, policy.ID)
						return
					}
				}
				agents[i] = append(agents[i], agent)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	ctx := t.Context()
	own := tenants[0]
	if _, err := store.AuthorizeAgent(ctx, own.app.ID, own.app.Secret, "", "agt_missing"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("credentials naming an unknown agent: expected ErrAgentNotFound, got %v", err)
	}
	if _, err := store.HeartbeatAgent(reporting[0], "agt_missing", "online"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("heartbeat of an unknown agent: expected ErrAgentNotFound, got %v", err)
	}
	if document, err := store.GetAgentPolicy(ctx, "agt_missing"); !errors.Is(err, control.ErrAgentNotFound) || document.PolicyID != "" {
		t.Fatalf("pull of an unknown agent: expected ErrAgentNotFound and no policy, got %q, %v", document.PolicyID, err)
	}

	gone, goneEnv := f.application("Gone")
	f.agent(gone, goneEnv, "gone-1")
	if err := store.DeleteApplication(admin.In(ctx), gone.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	live := len(agents[0]) + len(agents[1])
	page, err := store.ListAgents(ctx, control.AgentQuery{IncludeIgnored: true, Scope: tenancy.All()})
	if err != nil || page.Total != live {
		t.Fatalf("an unrestricted list holds the %d live agents: %d, %v", live, page.Total, err)
	}
	health, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.All()})
	if err != nil || health.Total != live || health.Online != live {
		t.Fatalf("fleet health counts %d agents, %d online, want %d of both: %v", health.Total, health.Online, live, err)
	}
	counted := 0
	groups, err := store.AgentStatusGroups(ctx, tenancy.All())
	for _, group := range groups {
		counted += group.Agents
		if group.ApplicationID == gone.ID {
			t.Fatalf("a status group of the deleted application %s", gone.ID)
		}
	}
	if err != nil || counted != live {
		t.Fatalf("status groups hold %d agents, want %d: %v", counted, live, err)
	}
	for i, tn := range tenants {
		scoped, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.Only(tn.app.ID)})
		if want := len(agents[i]); err != nil || scoped.Total != want {
			t.Fatalf("fleet health scoped to application %d counts %d agents, want %d: %v", i, scoped.Total, want, err)
		}
	}
}

func effectiveID(effective *control.EffectivePolicy) string {
	if effective == nil {
		return ""
	}
	return effective.PolicyID
}

// TestPostgresStoreMisplacedAgentsAreUnavailable checks the state the agents
// table can hold that no request can create: an agent whose application and
// environment both exist, but the environment is another application's.
// Authentication, a heartbeat and a pull each answer it as a failure of the
// server, never as agent_not_found (the daemon re-registers) or a bare
// not-found (it reads the policy as withdrawn), and a heartbeat records
// nothing. Agents beside it are unaffected, and moving the agent back repairs
// it. misplace stores the agent under the environment, bypassing the store as
// only a database can.
func TestPostgresStoreMisplacedAgentsAreUnavailable(t *testing.T) {
	store, admin := openScratchStore(t)
	// Both foreign keys hold: the agents table was created with one to the
	// application and one to the environment, and none that ties them together.
	misplace := func(agentID string, environmentID string) {
		if _, err := store.db.ExecContext(t.Context(), `UPDATE agents SET environment_id = $2 WHERE id = $1`, agentID, environmentID); err != nil {
			t.Fatal(err)
		}
	}
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Placed")
	_, foreignEnv := f.application("Elsewhere")
	policy := f.policy("Placed", "")
	f.assign(full(installation, policy.ID, 1))
	agent, neighbour := f.agent(app, env, "misplaced"), f.agent(app, env, "neighbour")
	reporting := storetest.AsAgentOf(t, store, app)

	requireInconsistent := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, control.ErrInconsistentPlacement) || !errors.Is(err, control.ErrUnavailable) || errors.Is(err, control.ErrNotFound) {
			t.Fatalf("%s: expected the inconsistent placement, a failure that is no not-found, got %v", label, err)
		}
	}
	misplace(agent.ID, foreignEnv.ID)
	_, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", agent.ID)
	requireInconsistent("authentication", err)
	_, err = store.HeartbeatAgent(reporting, agent.ID, "degraded")
	requireInconsistent("heartbeat", err)
	document, err := store.GetAgentPolicy(ctx, agent.ID)
	requireInconsistent("pull", err)
	if document.PolicyID != "" {
		t.Fatalf("pull: a failed pull carries no policy, got %q", document.PolicyID)
	}
	if view, err := store.GetAgent(ctx, agent.ID); err != nil || view.Status != "online" {
		t.Fatalf("a refused heartbeat records nothing: status %q, %v", view.Status, err)
	}
	if _, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", neighbour.ID); err != nil {
		t.Fatalf("a neighbour in the same application authenticates: %v", err)
	}
	if document, err := store.GetAgentPolicy(ctx, neighbour.ID); err != nil || document.PolicyID != policy.ID {
		t.Fatalf("a neighbour pulls its policy: %q, %v", document.PolicyID, err)
	}
	// Configuration resolution names a scope, not an agent: a pair that is not
	// one is not found, and a pull never reaches it with one.
	if _, err := store.ResolveApplicationConfig(ctx, app.ID, foreignEnv.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("configuration of another application's environment: expected ErrNotFound, got %v", err)
	}

	misplace(agent.ID, env.ID)
	if _, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", agent.ID); err != nil {
		t.Fatalf("authentication after the repair: %v", err)
	}
	if beat, err := store.HeartbeatAgent(reporting, agent.ID, "degraded"); err != nil || beat.Status != "degraded" {
		t.Fatalf("heartbeat after the repair: %q, %v", beat.Status, err)
	}
	if document, err := store.GetAgentPolicy(ctx, agent.ID); err != nil || document.PolicyID != policy.ID {
		t.Fatalf("pull after the repair: %q, %v", document.PolicyID, err)
	}
}

// TestPostgresStoreLastSeenNeverGoesBack checks that a heartbeat stamped
// earlier than what the agent last reported, as a clock that steps back stamps
// it, leaves the agent last seen when it was. A report carries nothing the
// server could order it by but its arrival, so the one that arrives last still
// replaces the status and runtime state whole; only the time is held. setNow
// sets the store's clock.
func TestPostgresStoreLastSeenNeverGoesBack(t *testing.T) {
	store, admin := openScratchStore(t)
	setNow := func(at time.Time) { store.now = func() time.Time { return at } }
	f := newFleet(t, store, admin)
	ctx := t.Context()
	start := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	setNow(start)
	app, env := f.application("Clock")
	agent := f.agent(app, env, "stepping")
	reporting := storetest.AsAgentOf(t, store, app)
	beat := func(at time.Time, status string, state *control.AgentRuntimeState) control.AgentView {
		t.Helper()
		setNow(at)
		if _, err := store.HeartbeatAgent(reporting, agent.ID, status, state); err != nil {
			t.Fatalf("heartbeat at %s: %v", at.Format(time.TimeOnly), err)
		}
		view, err := store.GetAgent(ctx, agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	require := func(label string, view control.AgentView, lastSeen time.Time, status string, installed string) {
		t.Helper()
		got := ""
		if view.RuntimeState != nil {
			got = view.RuntimeState.InstalledPolicyID
		}
		if !view.LastSeenAt.Equal(lastSeen) || view.Status != status || got != installed {
			t.Fatalf("%s: last seen %s, status %q, installed %q; want %s, %q, %q", label, view.LastSeenAt.UTC().Format(time.TimeOnly), view.Status, got, lastSeen.Format(time.TimeOnly), status, installed)
		}
	}

	later := start.Add(time.Minute)
	require("a heartbeat", beat(later, "online", &control.AgentRuntimeState{InstalledPolicyID: "pol_new"}), later, "online", "pol_new")
	require("a heartbeat stamped before the last one", beat(start.Add(10*time.Second), "degraded", &control.AgentRuntimeState{InstalledPolicyID: "pol_arrived_last"}),
		later, "degraded", "pol_arrived_last")
	require("a heartbeat stamped at the last one", beat(later, "online", nil), later, "online", "pol_arrived_last")
	after := start.Add(2 * time.Minute)
	require("a heartbeat after", beat(after, "online", nil), after, "online", "pol_arrived_last")
}

// TestPostgresStoreAuthorsAreRecordedAtWriteTime checks that a version's author
// and an assignment's actor are the user id, email and name the account had
// when they wrote, through an email change and the account's deletion.
// changeEmail changes the account behind the store's back: the users area never
// changes an email, which names the account, but what history records must not
// depend on that.
func TestPostgresStoreAuthorsAreRecordedAtWriteTime(t *testing.T) {
	store, admin := openScratchStore(t)
	exec := func(statement string, args ...any) {
		if _, err := store.db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	changeEmail := func(userID string, email string) { exec(`UPDATE users SET email = $2 WHERE id = $1`, userID, email) }
	ctx := t.Context()
	email := "author-" + strings.ToLower(control.NewID("x")) + "@example.com"
	author, err := store.CreateUser(admin.In(ctx), control.NewUser{
		Email: email, Name: "Author", Password: "correct-horse-battery-staple",
		Roles: []control.Role{control.RoleAdmin}, Access: control.UserAccess{Mode: control.AccessAll},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}
	writer := newFleet(t, store, storetest.SignIn(t, store, email, "correct-horse-battery-staple"))
	policy := writer.policy("Authored", "")
	writer.version(policy.ID, logRule("second"))
	writer.assign(full(installation, policy.ID, 2))

	want := control.UserActor(author.ID, email, "Author")
	check := func(stage string) {
		t.Helper()
		detail, err := store.GetPolicy(ctx, policy.ID)
		if err != nil || len(detail.Versions) != 2 || len(detail.Assignments) != 1 {
			t.Fatalf("%s: policy detail: %#v, %v", stage, detail, err)
		}
		got := map[string]control.RecordedActor{"version 2": *detail.Versions[0].CreatedBy, "version 1": *detail.Versions[1].CreatedBy, "policy assignment": detail.Assignments[0].CreatedBy}
		version, err := store.GetPolicyVersion(ctx, policy.ID, 1)
		if err != nil {
			t.Fatalf("%s: version: %v", stage, err)
		}
		got["version read alone"] = *version.CreatedBy
		list, err := store.ListPolicyAssignments(ctx, control.AssignmentQuery{})
		if err != nil || len(list.Items) != 1 {
			t.Fatalf("%s: assignments: %#v, %v", stage, list, err)
		}
		got["current assignment"] = list.Items[0].CreatedBy
		history, err := store.ListPolicyAssignmentHistory(ctx, control.AssignmentHistoryQuery{Scope: installation, Limit: 5})
		if err != nil || len(history.Items) != 1 {
			t.Fatalf("%s: history: %#v, %v", stage, history, err)
		}
		got["assignment history"] = history.Items[0].CreatedBy
		for what, actor := range got {
			if actor != want {
				t.Errorf("%s: %s author %#v, want %#v", stage, what, actor, want)
			}
		}
	}
	check("as written")
	changeEmail(author.ID, "renamed-"+email)
	check("after the email changed")
	if err := store.DeleteUser(admin.In(ctx), author.ID); err != nil {
		t.Fatalf("delete author: %v", err)
	}
	check("after the account was deleted")
}

// TestPostgresStatusConstraintMeansWhatGoMeans checks the stored-status
// constraint against rows written behind the store's back: it holds what
// control.NormalizedStatus accepts and refuses what it refuses.
func TestPostgresStatusConstraintMeansWhatGoMeans(t *testing.T) {
	store, _ := openScratchStore(t)
	ctx := t.Context()
	if _, err := store.db.ExecContext(ctx, `INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
		VALUES ('agt_status', $1, $2, 'status', 'java', '1.0.0', 'online', now())`, defaultAppID, defaultEnvironmentID); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"\voffline\v", " ONLINE ", "\tdisabled\f", "vofflinev", "onl\u0130ne", "\u00a0online"} {
		_, err := store.db.ExecContext(ctx, `UPDATE agents SET status = $1 WHERE id = 'agt_status'`, status)
		_, goErr := control.CheckReportedStatus(status)
		if (err == nil) != (goErr == nil) {
			t.Errorf("status %q: database says %v, Go says %v", status, err, goErr)
		}
	}
}
