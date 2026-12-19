package postgres

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// The races below are decided by who queues first on a lock the test holds.
// Postgres reports each waiter's backend as blocked before the next one starts
// and before the lock is released, so the order is fixed and nothing sleeps.

type fleetFixture struct {
	t      *testing.T
	store  *Store
	actor  string
	app    control.Application
	env    control.Environment
	policy control.Policy
}

func newFleetFixture(t *testing.T) fleetFixture {
	t.Helper()
	store, actor := openFreshStore(t)
	f := fleetFixture{t: t, store: store, actor: actor}
	var err error
	if f.app, err = store.CreateApplication(t.Context(), actor, control.Application{Name: "Races"}); err != nil {
		t.Fatal(err)
	}
	if f.env, err = store.CreateEnvironment(t.Context(), actor, f.app.ID, control.Environment{Name: "production", Kind: "production"}); err != nil {
		t.Fatal(err)
	}
	f.policy = f.newPolicy("Base")
	return f
}

func (f fleetFixture) newPolicy(name string) control.Policy {
	f.t.Helper()
	policy, err := f.store.CreatePolicy(f.t.Context(), f.actor, control.PolicyDraft{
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
	agent, err := f.store.RegisterAgent(f.t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: hostname, Version: "1.0.0"})
	if err != nil {
		f.t.Fatal(err)
	}
	return agent
}

func (f fleetFixture) assign(scope control.PolicyScope, policyID string, version int) control.PolicyAssignment {
	f.t.Helper()
	row, err := f.store.ChangePolicyAssignment(f.t.Context(), f.actor, control.AssignmentDraft{Scope: scope, Action: control.AssignPolicy, PolicyID: new(policyID), Version: &version}, f.revision())
	if err != nil {
		f.t.Fatal(err)
	}
	return row
}

func (f fleetFixture) holdOrganization(t *testing.T) heldLock {
	return beginLocked(t, f.store, fmt.Sprintf(`SELECT 1 FROM organizations WHERE id = '%s' FOR UPDATE`, f.store.organizationID))
}

func organizationScope() control.PolicyScope {
	return control.PolicyScope{Kind: control.ScopeOrganization}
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

// Two writers prepared at one revision, one for the organization and one for an
// environment, are the same race as two for one scope: the first to take the
// organization lock wins, the other is stale, and the revision rises once.
func TestAssignmentWritersAtOneRevisionSerializeAcrossScopes(t *testing.T) {
	f := newFleetFixture(t)
	revision := f.revision()
	draft := func(scope control.PolicyScope) control.AssignmentDraft {
		return control.AssignmentDraft{Scope: scope, Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)}
	}
	holder := f.holdOrganization(t)
	org, env := newWorker(t, f.store), newWorker(t, f.store)
	orgDone := pending(func() (control.PolicyAssignment, error) {
		return org.ChangePolicyAssignment(t.Context(), f.actor, draft(organizationScope()), revision)
	})
	requireBlocked(t, f.store, "the organization write", holder, org, orgDone)
	envDone := pending(func() (control.PolicyAssignment, error) {
		return env.ChangePolicyAssignment(t.Context(), f.actor, draft(f.environmentScope()), revision)
	})
	requireBlocked(t, f.store, "the environment write", holder, env, envDone)
	holder.release(t)

	if got := requireFinished(t, "the organization write", orgDone); got.err != nil || got.value.Revision != revision+1 {
		t.Fatalf("the writer that queued first must win at revision %d: %#v, %v", revision+1, got.value, got.err)
	}
	requireStale(t, "the environment write", requireFinished(t, "the environment write", envDone).err)
	if got := f.revision(); got != revision+1 {
		t.Fatalf("the revision rose to %d, want %d", got, revision+1)
	}
}

// Creating a version whose rules are the defaults and restoring the defaults
// name one version. Whichever reaches the policy row first allocates it, the
// other finds it.
func TestIdenticalVersionCreationAndRestoreDefaultsAllocateOnce(t *testing.T) {
	f := newFleetFixture(t)
	holder := beginLocked(t, f.store, fmt.Sprintf(`SELECT 1 FROM policies WHERE id = '%s' FOR UPDATE`, f.policy.ID))
	creator, restorer := newWorker(t, f.store), newWorker(t, f.store)
	type result struct {
		version control.PolicyVersion
		created bool
	}
	creatorDone := pending(func() (result, error) {
		version, created, err := creator.CreatePolicyVersion(t.Context(), f.actor, f.policy.ID, control.DefaultPolicyRules(), "")
		return result{version, created}, err
	})
	requireBlocked(t, f.store, "version creation", holder, creator, creatorDone)
	restorerDone := pending(func() (result, error) {
		version, created, err := restorer.RestorePolicyDefaults(t.Context(), f.actor, f.policy.ID)
		return result{version, created}, err
	})
	requireBlocked(t, f.store, "restoring defaults", holder, restorer, restorerDone)
	holder.release(t)

	made, found := requireFinished(t, "version creation", creatorDone), requireFinished(t, "restoring defaults", restorerDone)
	if made.err != nil || found.err != nil {
		t.Fatalf("both must succeed: %v, %v", made.err, found.err)
	}
	if !made.value.created || found.value.created || made.value.version.Version != 2 || found.value.version.Version != 2 {
		t.Fatalf("one allocation of version 2 expected: created=%v version=%d, then created=%v version=%d",
			made.value.created, made.value.version.Version, found.value.created, found.value.version.Version)
	}
	policy, err := f.store.GetPolicy(t.Context(), f.policy.ID)
	if err != nil || len(policy.Versions) != 2 {
		t.Fatalf("the policy must hold the first version and one allocation: %#v, %v", policy.Versions, err)
	}
}

// Archiving a policy and assigning it are decided by who takes the
// organization lock first, never both: no active assignment ever names an
// archived policy.
func TestArchiveAndAssignAreExclusive(t *testing.T) {
	for _, archiveFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("archive first %v", archiveFirst), func(t *testing.T) {
			f := newFleetFixture(t)
			revision := f.revision()
			holder := f.holdOrganization(t)
			archiver, assigner := newWorker(t, f.store), newWorker(t, f.store)
			archived := true
			archive := func() (control.Policy, error) {
				return archiver.UpdatePolicy(t.Context(), f.actor, f.policy.ID, control.PolicyPatch{Archived: &archived})
			}
			assign := func() (control.PolicyAssignment, error) {
				return assigner.ChangePolicyAssignment(t.Context(), f.actor, control.AssignmentDraft{Scope: organizationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)}, revision)
			}
			var archiveDone chan outcome[control.Policy]
			var assignDone chan outcome[control.PolicyAssignment]
			if archiveFirst {
				archiveDone = pending(archive)
				requireBlocked(t, f.store, "archiving", holder, archiver, archiveDone)
				assignDone = pending(assign)
				requireBlocked(t, f.store, "assigning", holder, assigner, assignDone)
			} else {
				assignDone = pending(assign)
				requireBlocked(t, f.store, "assigning", holder, assigner, assignDone)
				archiveDone = pending(archive)
				requireBlocked(t, f.store, "archiving", holder, archiver, archiveDone)
			}
			holder.release(t)
			archiving, assigning := requireFinished(t, "archiving", archiveDone), requireFinished(t, "assigning", assignDone)

			if archiveFirst {
				if archiving.err != nil {
					t.Fatalf("archiving first must succeed: %v", archiving.err)
				}
				requireStale(t, "assigning after the archive", assigning.err)
				if got := f.revision(); got != revision+1 {
					t.Fatalf("archiving must advance the revision to %d, got %d", revision+1, got)
				}
			} else {
				if assigning.err != nil {
					t.Fatalf("assigning first must succeed: %v", assigning.err)
				}
				if !errors.Is(archiving.err, control.ErrPolicyInUse) {
					t.Fatalf("archiving an assigned policy must be refused as in use, got %v", archiving.err)
				}
			}
			var archivedReferences int
			if err := f.store.db.QueryRowContext(t.Context(), `
				SELECT count(*) FROM policy_assignments pa JOIN policies p ON p.id IN (pa.policy_id, pa.baseline_policy_id)
				WHERE pa.superseded_at IS NULL AND p.archived_at IS NOT NULL`).Scan(&archivedReferences); err != nil || archivedReferences != 0 {
				t.Fatalf("no active assignment may name an archived policy: %d, %v", archivedReferences, err)
			}
		})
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
	holder := beginLocked(t, f.store,
		`LOCK TABLE application_settings IN ACCESS EXCLUSIVE MODE`,
		fmt.Sprintf(`INSERT INTO application_settings (application_id, environment_id, key, value) VALUES ('%s', NULL, 'protection.allowlist', '{"enabled": true, "mode": "block", "entries": []}')
			ON CONFLICT (application_id, key) WHERE environment_id IS NULL DO UPDATE SET value = EXCLUDED.value`, f.app.ID))
	puller := newWorker(t, f.store)
	done := pending(func() (control.AgentPolicy, error) { return puller.GetAgentPolicy(t.Context(), agent.ID) })
	requireBlocked(t, f.store, "the pull", holder, puller, done)
	f.assign(f.applicationScope(), second.ID, 1)
	holder.release(t)

	got := requireFinished(t, "the pull", done)
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.value.PolicyID != f.policy.ID || got.value.Config.Allowlist["enabled"] != before.Config.Allowlist["enabled"] {
		t.Fatalf("the pull must be the document from before both changes: policy %s allowlist %v, want %s and %v",
			got.value.PolicyID, got.value.Config.Allowlist, f.policy.ID, before.Config.Allowlist)
	}
	after, err := f.store.GetAgentPolicy(t.Context(), agent.ID)
	if err != nil || after.PolicyID != second.ID || after.Config.Allowlist["enabled"] != true {
		t.Fatalf("the next pull must be the document after both: %#v, %v", after, err)
	}
}

// A preview's counts and its revision come from one snapshot: an agent that
// goes away and an override that is removed while it counts do not reach it.
func TestPreviewIsOneSnapshotOfAgentsAndAssignments(t *testing.T) {
	f := newFleetFixture(t)
	override := f.newPolicy("Override")
	other, err := f.store.CreateEnvironment(t.Context(), f.actor, f.app.ID, control.Environment{Name: "staging", Kind: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	otherScope := control.PolicyScope{Kind: control.ScopeEnvironment, ApplicationID: f.app.ID, EnvironmentID: other.ID}
	overrideRow := f.assign(otherScope, override.ID, 1)
	stays, goes := f.agent("stays"), f.agent("goes")
	revision := f.revision()

	holder := beginLocked(t, f.store,
		`LOCK TABLE agents IN ACCESS EXCLUSIVE MODE`,
		fmt.Sprintf(`DELETE FROM agents WHERE id = '%s'`, goes.ID))
	previewer := newWorker(t, f.store)
	done := pending(func() (control.AssignmentPreview, error) {
		return previewer.PreviewPolicyAssignment(t.Context(), control.AssignmentDraft{Scope: organizationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)})
	})
	requireBlocked(t, f.store, "the preview", holder, previewer, done)
	if _, err := f.store.ChangePolicyAssignment(t.Context(), f.actor, control.AssignmentDraft{Scope: otherScope, Action: control.UnassignPolicy}, revision); err != nil {
		t.Fatal(err)
	}
	holder.release(t)

	got := requireFinished(t, "the preview", done)
	if got.err != nil {
		t.Fatal(got.err)
	}
	preview := got.value
	if preview.Revision != revision || preview.AffectedAgents != 2 || len(preview.OverriddenScopes) != 1 || preview.OverriddenScopes[0].Key() != overrideRow.Scope.Key() {
		t.Fatalf("the preview must be the state at revision %d with both agents (%s, %s) and the override: %#v", revision, stays.ID, goes.ID, preview)
	}
}

// Registration locks the live application before it validates anything, so an
// application deleted while a registration waits is found deleted: the
// registration is refused and stores no agent.
func TestRegistrationWaitsForTheApplicationRowAndFindsItDeleted(t *testing.T) {
	f := newFleetFixture(t)
	holder := beginLocked(t, f.store,
		fmt.Sprintf(`SELECT 1 FROM applications WHERE id = '%s' FOR UPDATE`, f.app.ID),
		fmt.Sprintf(`UPDATE applications SET deleted_at = now() WHERE id = '%s'`, f.app.ID))
	registrar := newWorker(t, f.store)
	done := pending(func() (control.Agent, error) {
		return registrar.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: "late", Version: "1.0.0"})
	})
	requireBlocked(t, f.store, "the registration", holder, registrar, done)
	holder.release(t)

	if got := requireFinished(t, "the registration", done); !errors.Is(got.err, control.ErrUnauthorized) {
		t.Fatalf("registering with a deleted application must be refused, got %#v, %v", got.value, got.err)
	}
	var stored int
	if err := f.store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM agents`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("a refused registration stores nothing: %d agents, %v", stored, err)
	}
}

// A heartbeat keeps the agent row it updated locked while it reads the
// assignments, so the agent cannot be deleted between the two: a deletion that
// arrives meanwhile waits for the heartbeat's own backend.
func TestHeartbeatResolvesUnderTheAgentRowLock(t *testing.T) {
	f := newFleetFixture(t)
	f.assign(f.applicationScope(), f.policy.ID, 1)
	agent := f.agent("beating")
	holder := beginLocked(t, f.store, `LOCK TABLE policy_assignments IN ACCESS EXCLUSIVE MODE`)
	beater, deleter := newWorker(t, f.store), newWorker(t, f.store)
	beat := pending(func() (control.Agent, error) { return beater.HeartbeatAgent(t.Context(), agent.ID, "online") })
	requireBlocked(t, f.store, "the heartbeat", holder, beater, beat)
	deletion := pending(func() (control.AgentBatchOperationReport, error) {
		return deleter.DeleteAgents(t.Context(), f.actor, []string{agent.ID})
	})
	requireBlocked(t, f.store, "the deletion", heldLock{pid: beater.pid}, deleter, deletion)
	holder.release(t)

	got := requireFinished(t, "the heartbeat", beat)
	if got.err != nil || got.value.Effective == nil || got.value.Effective.PolicyID != f.policy.ID {
		t.Fatalf("the heartbeat resolved the live agent's assignment: %#v, %v", got.value.Effective, got.err)
	}
	if gone := requireFinished(t, "the deletion", deletion); gone.err != nil || gone.value.Count != 1 {
		t.Fatalf("the deletion follows the heartbeat: %#v, %v", gone.value, gone.err)
	}
}
