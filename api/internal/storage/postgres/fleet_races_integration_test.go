package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// The snapshot checks below hold a table lock to stop a reader between two of
// its statements while changes commit; Postgres reports the reader's backend
// as blocked before the changes start, so the order is fixed and nothing
// sleeps.

type fleetFixture struct {
	t      *testing.T
	store  *Store
	actor  storetest.Actor
	app    control.Application
	env    control.Environment
	policy control.Policy
}

func newFleetFixture(t *testing.T) fleetFixture {
	t.Helper()
	store, admin := openScratchStore(t)
	f := fleetFixture{t: t, store: store, actor: admin}
	var err error
	if f.app, err = store.CreateApplication(f.actor.In(t.Context()), control.Application{Name: "Races"}); err != nil {
		t.Fatal(err)
	}
	if f.env, err = store.CreateEnvironment(f.actor.In(t.Context()), f.app.ID, control.Environment{Name: "production", Kind: "production"}); err != nil {
		t.Fatal(err)
	}
	f.policy = f.newPolicy("Base")
	return f
}

func (f fleetFixture) newPolicy(name string) control.Policy {
	f.t.Helper()
	policy, err := f.store.CreatePolicy(f.actor.In(f.t.Context()), control.PolicyDraft{
		Name:  name + " " + control.NewID("pol"),
		Rules: []control.Rule{{Name: name, Hook: "command", Action: "log", Severity: "high", Expression: "message contains " + name}},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return policy
}

func (f fleetFixture) revision() int64 {
	f.t.Helper()
	list, err := f.store.ListPolicyAssignments(f.t.Context(), control.AssignmentQuery{})
	if err != nil {
		f.t.Fatal(err)
	}
	return list.Revision
}

func (f fleetFixture) agent(hostname string) control.Agent {
	f.t.Helper()
	agent, err := storetest.RegisterAgent(f.t.Context(), f.store, f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: hostname, Version: "1.0.0"})
	if err != nil {
		f.t.Fatal(err)
	}
	return agent
}

func (f fleetFixture) assign(scope control.PolicyScope, policyID string, version int) control.PolicyAssignment {
	f.t.Helper()
	row, err := f.store.ChangePolicyAssignment(f.actor.In(f.t.Context()), control.AssignmentDraft{Scope: scope, Action: control.AssignPolicy, PolicyID: new(policyID), Version: &version}, f.revision())
	if err != nil {
		f.t.Fatal(err)
	}
	return row
}

func installationScope() control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeInstallation}
}

func (f fleetFixture) environmentScope() control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeEnvironment, ApplicationID: f.app.ID, EnvironmentID: f.env.ID}
}

func (f fleetFixture) applicationScope() control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: f.app.ID}
}

func requireStale(t *testing.T, what string, err error) {
	t.Helper()
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || conflict.Field != "/expected_revision" {
		t.Fatalf("%s: want the stale revision conflict, got %v", what, err)
	}
}

// Archiving a policy and assigning it, prepared at one revision each, end as
// one of their serial orders, never both: no active assignment ever names an
// archived policy.
func TestArchiveAndAssignAreExclusive(t *testing.T) {
	for range 5 {
		f := newFleetFixture(t)
		revision := f.revision()
		archived := true
		patch := control.PolicyPatch{ExpectedRevision: f.policy.Revision, Archived: &archived}
		archiving := pendingValue(func() (control.Policy, error) {
			return f.store.UpdatePolicy(f.actor.In(t.Context()), f.policy.ID, patch)
		})
		assigning := pendingValue(func() (control.PolicyAssignment, error) {
			draft := control.AssignmentDraft{Scope: installationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)}
			return f.store.ChangePolicyAssignment(f.actor.In(t.Context()), draft, revision)
		})
		archive, assign := requireFinished(t, "archiving", archiving), requireFinished(t, "assigning", assigning)
		switch {
		case archive.err == nil:
			requireStale(t, "assigning after the archive", assign.err)
			if got := f.revision(); got != revision+1 {
				t.Fatalf("archiving must advance the revision to %d, got %d", revision+1, got)
			}
		case assign.err == nil:
			if !errors.Is(archive.err, control.ErrPolicyInUse) {
				t.Fatalf("archiving an assigned policy must be refused as in use, got %v", archive.err)
			}
		default:
			t.Fatalf("one of the two must succeed: archiving %v, assigning %v", archive.err, assign.err)
		}
		var archivedReferences int
		if err := f.store.db.QueryRowContext(t.Context(), `
			SELECT count(*) FROM policy_assignments pa JOIN policies p ON p.id IN (pa.policy_id, pa.baseline_policy_id)
			WHERE pa.superseded_at IS NULL AND p.archived_at IS NOT NULL`).Scan(&archivedReferences); err != nil || archivedReferences != 0 {
			t.Fatalf("no active assignment may name an archived policy: %d, %v", archivedReferences, err)
		}
	}
}

// A pull is one snapshot. An assignment change and a settings change that
// commit while it reads give it the document from before both, whole, and the
// next pull the document after both.
func TestPulledDocumentIsOneSnapshotAcrossAssignmentsAndSettings(t *testing.T) {
	f := newFleetFixture(t)
	second := f.newPolicy("Second")
	f.assign(f.applicationScope(), f.policy.ID, 1)
	agent := f.agent("pull")
	before, err := f.store.GetAgentPolicy(t.Context(), agent.ID)
	if err != nil || before.PolicyID != f.policy.ID {
		t.Fatalf("pull before: %#v, %v", before, err)
	}

	// The pull reads settings last. The holder keeps them locked, changes
	// them, and commits when the assignment change has.
	holder := beginLocked(t, f.store, `LOCK TABLE protection_settings IN ACCESS EXCLUSIVE MODE`)
	holder.exec(t, `INSERT INTO protection_settings (application_id, environment_id, allowlist_enabled, revision) VALUES ($1, NULL, true, 1)
		ON CONFLICT (application_id) WHERE environment_id IS NULL DO UPDATE SET allowlist_enabled = true, revision = protection_settings.revision + 1`, f.app.ID)
	puller := newWorker(t, f.store)
	done := pendingValue(func() (control.AgentPolicy, error) { return puller.GetAgentPolicy(t.Context(), agent.ID) })
	requireBlocked(t, f.store, "the pull", holder, puller, done)
	f.assign(f.applicationScope(), second.ID, 1)
	holder.release(t)

	got := requireFinished(t, "the pull", done)
	if got.err != nil {
		t.Fatal(got.err)
	}
	if !reflect.DeepEqual(got.value, before) {
		t.Fatalf("the pull must be the document from before both changes:\n%#v\nwant\n%#v", got.value, before)
	}
	after, err := f.store.GetAgentPolicy(t.Context(), agent.ID)
	if err != nil || after.PolicyID != second.ID || !after.Config.Allowlist.Enabled {
		t.Fatalf("the next pull must be the document after both: %#v, %v", after, err)
	}
}

// Every setting a pull resolves comes from its snapshot. The pull is held
// after its first read; production settings writes at the application and the
// environment, one removing the environment's own row so it inherits again,
// commit meanwhile. The pull is the whole document from before them, inherited
// members included, and the next pull the document after them.
func TestPulledSettingsAreOneSnapshotWithInheritance(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	f.assign(f.applicationScope(), f.policy.ID, 1)
	agent := f.agent("settings")
	put := func(environmentID string, patch control.SettingsPatch) {
		t.Helper()
		scope := control.SettingsScope{ApplicationID: f.app.ID, EnvironmentID: environmentID}
		current, err := f.store.ScopeSettings(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		patch.ExpectedRevision = current.Revision
		if _, err := f.store.UpdateScopeSettings(f.actor.In(ctx), scope, patch); err != nil {
			t.Fatalf("settings of %q: %v", environmentID, err)
		}
	}
	monitor, enforce, log, block := "monitor", "enforce", "log", "block"
	enabled, disabled := true, false
	put("", control.SettingsPatch{Hardening: &control.HardeningFields{Mode: &monitor, OutsideRequest: &log}})
	put(f.env.ID, control.SettingsPatch{Hardening: &control.HardeningFields{Mode: &enforce}})
	put("", control.SettingsPatch{Allowlist: &control.AllowlistFields{Enabled: &enabled, Entries: &[]string{"/health"}}})
	before, err := f.store.GetAgentPolicy(ctx, agent.ID)
	if err != nil || before.Config.Hardening.OutsideRequest != "log" || before.Config.Hardening.Mode != "enforce" || before.Config.DecisionModel != nil {
		t.Fatalf("the environment inherits outside_request and keeps its mode: %#v, %v", before.Config, err)
	}

	holder := beginLocked(t, f.store, `LOCK TABLE policy_assignments IN ACCESS EXCLUSIVE MODE`)
	puller := newWorker(t, f.store)
	done := pendingValue(func() (control.AgentPolicy, error) { return puller.GetAgentPolicy(ctx, agent.ID) })
	requireBlocked(t, f.store, "the pull", holder, puller, done)
	put("", control.SettingsPatch{Hardening: &control.HardeningFields{Mode: &monitor, OutsideRequest: &block}})
	put(f.env.ID, control.SettingsPatch{Clear: []string{"hardening.mode"}})
	model, err := json.Marshal(control.DefaultDecisionModel())
	if err != nil {
		t.Fatal(err)
	}
	put(f.env.ID, control.SettingsPatch{DecisionModel: model})
	put("", control.SettingsPatch{Allowlist: &control.AllowlistFields{Enabled: &disabled, Entries: &[]string{}}})
	holder.release(t)

	got := requireFinished(t, "the pull", done)
	if got.err != nil {
		t.Fatal(got.err)
	}
	if !reflect.DeepEqual(got.value, before) {
		t.Fatalf("the pull must be the whole document from before the settings writes:\n%#v\nwant\n%#v", got.value.Config, before.Config)
	}
	after, err := f.store.GetAgentPolicy(ctx, agent.ID)
	if err != nil || after.Config.Hardening.OutsideRequest != "block" || after.Config.Hardening.Mode != "monitor" ||
		after.Config.DecisionModel == nil || after.Config.Allowlist.Enabled {
		t.Fatalf("the next pull must be the document after the writes: %#v, %v", after.Config, err)
	}
}

// A preview's counts and its revision come from one snapshot: an agent that
// goes away and an override that is removed while it counts do not reach it.
// Two agents sit inside the override, so removing it changes what the
// preview counts as decided.
func TestPreviewIsOneSnapshotOfAgentsAndAssignments(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	override := f.newPolicy("Override")
	other, err := f.store.CreateEnvironment(f.actor.In(ctx), f.app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	otherScope := control.PolicyScope{Kind: control.ScopeEnvironment, ApplicationID: f.app.ID, EnvironmentID: other.ID}
	f.assign(otherScope, override.ID, 1)
	f.agent("stays")
	goes := f.agent("goes")
	for _, hostname := range []string{"overridden-1", "overridden-2"} {
		if _, err := storetest.RegisterAgent(ctx, f.store, f.app.ID, f.app.Secret, control.Agent{EnvironmentID: other.ID, Hostname: hostname, Version: "1.0.0"}); err != nil {
			t.Fatal(err)
		}
	}
	draft := control.AssignmentDraft{Scope: installationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)}
	before, err := f.store.PreviewPolicyAssignment(ctx, draft)
	if err != nil || before.AffectedAgents != 2 || before.TargetAgents != 2 || len(before.OverriddenScopes) != 1 {
		t.Fatalf("before: the two agents outside the override are decided: %#v, %v", before, err)
	}

	holder := beginLocked(t, f.store, `LOCK TABLE agents IN ACCESS EXCLUSIVE MODE`)
	holder.exec(t, `DELETE FROM agents WHERE id = $1`, goes.ID)
	previewer := newWorker(t, f.store)
	done := pendingValue(func() (control.AssignmentPreview, error) { return previewer.PreviewPolicyAssignment(ctx, draft) })
	requireBlocked(t, f.store, "the preview", holder, previewer, done)
	if _, err := f.store.ChangePolicyAssignment(f.actor.In(ctx), control.AssignmentDraft{Scope: otherScope, Action: control.UnassignPolicy}, before.Revision); err != nil {
		t.Fatal(err)
	}
	holder.release(t)

	got := requireFinished(t, "the preview", done)
	if got.err != nil || !reflect.DeepEqual(got.value, before) {
		t.Fatalf("the preview must be the state at revision %d:\n%#v\nwant\n%#v (%v)", before.Revision, got.value, before, got.err)
	}
	after, err := f.store.PreviewPolicyAssignment(ctx, draft)
	if err != nil || after.Revision != before.Revision+1 || after.AffectedAgents != 3 || after.TargetAgents != 3 || len(after.OverriddenScopes) != 0 {
		t.Fatalf("after: the agent that stayed and the two the override no longer covers: %#v, %v", after, err)
	}
}

// Registrations into one environment run beside each other: many at once
// all register.
func TestRegistrationsRunTogether(t *testing.T) {
	f := newFleetFixture(t)
	const together = 8
	results := make([]chan outcome[control.Agent], together)
	for i := range together {
		results[i] = pendingValue(func() (control.Agent, error) {
			return storetest.RegisterAgent(t.Context(), f.store, f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: fmt.Sprintf("together-%d", i), Version: "1.0.0"})
		})
	}
	ids := map[string]bool{}
	for i, done := range results {
		got := requireFinished(t, "a concurrent registration", done)
		if got.err != nil {
			t.Fatalf("registration %d: %v", i, got.err)
		}
		ids[got.value.ID] = true
	}
	if len(ids) != together {
		t.Fatalf("%d registrations stored %d agents", together, len(ids))
	}
}
