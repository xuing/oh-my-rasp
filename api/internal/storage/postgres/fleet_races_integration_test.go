package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// The races below are decided by who queues first on a lock the test holds.
// Postgres reports each waiter's backend as blocked before the next one starts
// and before the lock is released, so the order is fixed and nothing sleeps.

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
	agent, err := f.store.RegisterAgent(f.t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: hostname, Version: "1.0.0"})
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

func (f fleetFixture) holdOrganization(t *testing.T) heldLock {
	return beginLocked(t, f.store, `SELECT 1 FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, f.store.organizationID)
}

// organizationLock is the statement assignment writers serialize on.
const organizationLock = "SELECT assignment_revision FROM organizations WHERE id = $1 FOR NO KEY UPDATE"

func organizationScope() control.PolicyScope {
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
	orgDone := pendingValue(func() (control.PolicyAssignment, error) {
		return org.ChangePolicyAssignment(f.actor.In(t.Context()), draft(organizationScope()), revision)
	})
	requireBlocked(t, f.store, "the organization write", holder, org, orgDone)
	requireWaitingIn(t, f.store, "the organization write", org, organizationLock)
	envDone := pendingValue(func() (control.PolicyAssignment, error) {
		return env.ChangePolicyAssignment(f.actor.In(t.Context()), draft(f.environmentScope()), revision)
	})
	requireBlocked(t, f.store, "the environment write", holder, env, envDone)
	requireWaitingIn(t, f.store, "the environment write", env, organizationLock)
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
	holder := beginLocked(t, f.store, `SELECT 1 FROM policies WHERE id = $1 FOR UPDATE`, f.policy.ID)
	creator, restorer := newWorker(t, f.store), newWorker(t, f.store)
	type result struct {
		version control.PolicyVersion
		created bool
	}
	creatorDone := pendingValue(func() (result, error) {
		version, created, err := creator.CreatePolicyVersion(f.actor.In(t.Context()), f.policy.ID, control.DefaultPolicyRules(), "")
		return result{version, created}, err
	})
	requireBlocked(t, f.store, "version creation", holder, creator, creatorDone)
	restorerDone := pendingValue(func() (result, error) {
		version, created, err := restorer.RestorePolicyDefaults(f.actor.In(t.Context()), f.policy.ID)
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
				return archiver.UpdatePolicy(f.actor.In(t.Context()), f.policy.ID, control.PolicyPatch{Archived: &archived})
			}
			assign := func() (control.PolicyAssignment, error) {
				return assigner.ChangePolicyAssignment(f.actor.In(t.Context()), control.AssignmentDraft{Scope: organizationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)}, revision)
			}
			var archiveDone chan outcome[control.Policy]
			var assignDone chan outcome[control.PolicyAssignment]
			if archiveFirst {
				archiveDone = pendingValue(archive)
				requireBlocked(t, f.store, "archiving", holder, archiver, archiveDone)
				assignDone = pendingValue(assign)
				requireBlocked(t, f.store, "assigning", holder, assigner, assignDone)
			} else {
				assignDone = pendingValue(assign)
				requireBlocked(t, f.store, "assigning", holder, assigner, assignDone)
				archiveDone = pendingValue(archive)
				requireBlocked(t, f.store, "archiving", holder, archiver, archiveDone)
			}
			requireWaitingIn(t, f.store, "archiving", archiver, organizationLock)
			requireWaitingIn(t, f.store, "assigning", assigner, organizationLock)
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
		if _, err := f.store.RegisterAgent(ctx, f.app.ID, f.app.Secret, control.Agent{EnvironmentID: other.ID, Hostname: hostname, Version: "1.0.0"}); err != nil {
			t.Fatal(err)
		}
	}
	draft := control.AssignmentDraft{Scope: organizationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)}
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

// Registration locks the live application before it validates anything, so an
// application deleted while a registration waits is found deleted: the
// registration is refused and stores no agent.
func TestRegistrationWaitsForTheApplicationRowAndFindsItDeleted(t *testing.T) {
	f := newFleetFixture(t)
	holder := beginLocked(t, f.store, `SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, f.app.ID)
	holder.exec(t, `UPDATE applications SET deleted_at = now() WHERE id = $1`, f.app.ID)
	registrar := newWorker(t, f.store)
	done := pendingValue(func() (control.Agent, error) {
		return registrar.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: "late", Version: "1.0.0"})
	})
	requireBlocked(t, f.store, "the registration", holder, registrar, done)
	requireWaitingIn(t, f.store, "the registration", registrar, "FROM applications")
	holder.release(t)

	if got := requireFinished(t, "the registration", done); !errors.Is(got.err, control.ErrUnauthorized) {
		t.Fatalf("registering with a deleted application must be refused, got %#v, %v", got.value, got.err)
	}
	var stored int
	if err := f.store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM agents`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("a refused registration stores nothing: %d agents, %v", stored, err)
	}
}

// Registration shares the environment row it registers into, so an
// environment removed while a registration waits is found missing: the
// registration is refused and stores no agent, rather than failing on the
// agent's foreign key.
func TestRegistrationWaitsForTheEnvironmentRowAndFindsItGone(t *testing.T) {
	f := newFleetFixture(t)
	holder := beginLocked(t, f.store, `SELECT 1 FROM environments WHERE id = $1 FOR UPDATE`, f.env.ID)
	holder.exec(t, `DELETE FROM environments WHERE id = $1`, f.env.ID)
	registrar := newWorker(t, f.store)
	done := pendingValue(func() (control.Agent, error) {
		return registrar.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: "late", Version: "1.0.0"})
	})
	requireBlocked(t, f.store, "the registration", holder, registrar, done)
	requireWaitingIn(t, f.store, "the registration", registrar, "SELECT 1 FROM environments WHERE id = $1 AND application_id = $2 FOR SHARE")
	holder.release(t)

	if got := requireFinished(t, "the registration", done); !errors.Is(got.err, control.ErrNotFound) {
		t.Fatalf("registering into a removed environment must find it missing, got %#v, %v", got.value, got.err)
	}
	var stored int
	if err := f.store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM agents`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("a refused registration stores nothing: %d agents, %v", stored, err)
	}
}

// Registrations share the application and environment rows, so they never
// wait for each other: one proceeds while another holds what a registration
// holds, and many at once all register.
func TestRegistrationsShareTheirRows(t *testing.T) {
	f := newFleetFixture(t)
	holder := beginLocked(t, f.store, `SELECT 1 FROM applications WHERE id = $1 FOR SHARE`, f.app.ID)
	holder.exec(t, `SELECT 1 FROM environments WHERE id = $1 FOR SHARE`, f.env.ID)
	registrar := newWorker(t, f.store)
	done := pendingValue(func() (control.Agent, error) {
		return registrar.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: "beside", Version: "1.0.0"})
	})
	if got := requireFinished(t, "a registration beside another", done); got.err != nil {
		t.Fatalf("a registration must not wait for another: %v", got.err)
	}
	holder.release(t)

	const together = 8
	results := make([]chan outcome[control.Agent], together)
	for i := range together {
		w := newWorker(t, f.store)
		results[i] = pendingValue(func() (control.Agent, error) {
			return w.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: fmt.Sprintf("together-%d", i), Version: "1.0.0"})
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

// A heartbeat keeps the agent row it updated locked while it reads the
// assignments, so the agent cannot be deleted between the two: a deletion that
// arrives meanwhile waits for the heartbeat's own backend.
func TestHeartbeatResolvesUnderTheAgentRowLock(t *testing.T) {
	f := newFleetFixture(t)
	f.assign(f.applicationScope(), f.policy.ID, 1)
	agent := f.agent("beating")
	holder := beginLocked(t, f.store, `LOCK TABLE policy_assignments IN ACCESS EXCLUSIVE MODE`)
	beater, deleter := newWorker(t, f.store), newWorker(t, f.store)
	beat := pendingValue(func() (control.Agent, error) { return beater.HeartbeatAgent(t.Context(), agent.ID, "online") })
	requireBlocked(t, f.store, "the heartbeat", holder, beater, beat)
	deletion := pendingValue(func() (control.AgentBatchOperationReport, error) {
		return deleter.DeleteAgents(f.actor.In(t.Context()), []string{agent.ID})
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

// Two heartbeats of one agent take their timestamps in the order they commit.
// The first is held inside its clock, which a heartbeat reads only once it has
// the agent row, so the second cannot start its own before the first has
// finished: the agent's last-seen time ends at the second's, never at the
// first's, which a heartbeat that read its clock before its row would write
// over it.
func TestHeartbeatsOfOneAgentTakeTheirTimeUnderTheRowLock(t *testing.T) {
	f := newFleetFixture(t)
	agent := f.agent("racing")
	first, second := time.Now().Add(time.Hour).Truncate(time.Microsecond), time.Now().Add(2*time.Hour).Truncate(time.Microsecond)
	var reads atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	clock := func() time.Time {
		if reads.Add(1) == 1 {
			close(entered)
			<-release
			return first
		}
		return second
	}
	slow, quick := newWorker(t, f.store), newWorker(t, f.store)
	slow.now, quick.now = clock, clock

	slowDone := pendingValue(func() (control.Agent, error) { return slow.HeartbeatAgent(t.Context(), agent.ID, "online") })
	<-entered
	quickDone := pendingValue(func() (control.Agent, error) { return quick.HeartbeatAgent(t.Context(), agent.ID, "degraded") })
	requireBlocked(t, f.store, "the second heartbeat", heldLock{pid: slow.pid}, quick, quickDone)
	close(release)

	for what, done := range map[string]chan outcome[control.Agent]{"the first heartbeat": slowDone, "the second heartbeat": quickDone} {
		if got := requireFinished(t, what, done); got.err != nil {
			t.Fatalf("%s: %v", what, got.err)
		}
	}
	view, err := f.store.GetAgent(t.Context(), agent.ID)
	if err != nil || !view.LastSeenAt.Equal(second) || view.Status != "degraded" {
		t.Fatalf("the agent was last seen at %s with status %q after heartbeats stamped %s then %s (%v)", view.LastSeenAt, view.Status, first, second, err)
	}
}
