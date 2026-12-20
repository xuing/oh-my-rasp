package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// The database buckets agents for the canary with a function of its own, so the
// views and previews it classifies agree with what an agent resolves in Go.
func TestCanaryBucketInSQLMatchesTheResolver(t *testing.T) {
	store, _ := openScratchStore(t)
	ids := []string{"", "a", "agt_0000000000000000", "agt_3f9c2a1b7d4e5f60", "agt_ffffffffffffffff", "agt_émoji", "日本語のエージェント", control.NewID("agt") + control.NewID("agt")}
	for range 3000 {
		ids = append(ids, control.NewID("agt"))
	}
	rows, err := store.db.QueryContext(t.Context(), `SELECT id, ohmyrasp_canary_bucket(id) FROM unnest($1::text[]) AS id`, ids)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var id string
		var bucket int
		if err := rows.Scan(&id, &bucket); err != nil {
			t.Fatal(err)
		}
		if want := control.CanaryBucket(id); bucket != want {
			t.Fatalf("bucket of %q: SQL %d, Go %d", id, bucket, want)
		}
		checked++
	}
	if err := rows.Err(); err != nil || checked != len(ids) {
		t.Fatalf("checked %d of %d ids: %v", checked, len(ids), err)
	}
}

// requireScanned checks that what the store handed Go in one call stays
// within a bound that does not grow with the data the call was made over.
// The rows are counted at the driver, over every statement the call ran.
func requireScanned(t *testing.T, what string, rows *scannedRows, bound int) {
	t.Helper()
	t.Logf("%s scanned %d rows (bound %d)", what, rows.total(), bound)
	if got := rows.total(); got > bound {
		t.Fatalf("%s scanned %d rows, more than the %d it is bounded by:%s", what, got, bound, rows.describe())
	}
}

// Fleet reads cut their rows in the database: a page reads a page of agents
// and what describes the fleet, however many agents there are.
func TestFleetReadsAreBoundedInSQL(t *testing.T) {
	f := newFleetFixture(t)
	f.assign(f.applicationScope(), f.policy.ID, 1)
	const agents, slack = 40, 3
	for i := range agents {
		f.agent(fmt.Sprintf("bounded-%d", i))
	}
	store, rows := countingRows(t, f.store)

	page, err := store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, Limit: 7, Offset: 5})
	if err != nil || page.Total != agents || len(page.Items) != 7 {
		t.Fatalf("a page of 7 of %d: total %d items %d, %v", agents, page.Total, len(page.Items), err)
	}
	requireScanned(t, "a page of 7 agents", rows, 7+slack)
	rows.reset()
	filtered, err := store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, PolicyStatuses: []string{control.PolicyUnknown}, Limit: 3})
	if err != nil || filtered.Total != agents || len(filtered.Items) != 3 {
		t.Fatalf("a filter is applied before the page: total %d items %d, %v", filtered.Total, len(filtered.Items), err)
	}
	requireScanned(t, "a filtered page of 3 agents", rows, 3+slack)
	rows.reset()
	policies, err := store.ListPolicies(t.Context(), control.PolicyQuery{})
	if err != nil {
		t.Fatal(err)
	}
	requireScanned(t, "the policy list", rows, len(policies)+slack)
}

// Connectivity is derived in the database from real rows: a heartbeat older
// than the threshold makes an agent offline, one exactly at the threshold
// does not, as control.AgentConnectivity says.
func TestAgentConnectivityAtTheThreshold(t *testing.T) {
	f := newFleetFixture(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	f.store.now = func() time.Time { return now }
	f.store.WithAgentOfflineTTL(90 * time.Second)
	cutoff := now.Add(-90 * time.Second)
	for name, lastSeen := range map[string]time.Time{"before": cutoff.Add(-time.Microsecond), "at": cutoff, "after": cutoff.Add(time.Microsecond)} {
		agent := f.agent("threshold-" + name)
		if _, err := f.store.db.ExecContext(t.Context(), `UPDATE agents SET last_seen_at = $2 WHERE id = $1`, agent.ID, lastSeen); err != nil {
			t.Fatal(err)
		}
		view, err := f.store.GetAgent(t.Context(), agent.ID)
		want := control.AgentConnectivity("online", lastSeen, now, 90*time.Second)
		if err != nil || view.Connectivity != want {
			t.Fatalf("heartbeat %s the threshold: %q, Go says %q (%v)", name, view.Connectivity, want, err)
		}
		if (name == "before") != (want == control.AgentOffline) {
			t.Fatalf("heartbeat %s the threshold: Go says %q", name, want)
		}
	}
}

// Version statuses are decided in the database: agents with many distinct
// versions, the breaking input of a filter decided in Go, page one row.
func TestVersionStatusPagesReadOnePage(t *testing.T) {
	f := newFleetFixture(t)
	if _, err := f.store.UpdateSystemSettings(f.actor.In(t.Context()), control.SystemSettingsChange{AgentMinimumVersion: control.SettingChange{Set: new("1.0.0")}}); err != nil {
		t.Fatal(err)
	}
	const current = 300
	for i := range current {
		if _, err := f.store.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: fmt.Sprintf("v-%d", i), Version: fmt.Sprintf("1.2.3+build.%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.store.RegisterAgent(t.Context(), f.app.ID, f.app.Secret, control.Agent{EnvironmentID: f.env.ID, Hostname: "old", Version: "0.9.0"}); err != nil {
		t.Fatal(err)
	}
	store, rows := countingRows(t, f.store)
	page, err := store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, VersionStatuses: []string{control.VersionCurrent}, Limit: 1})
	if err != nil || page.Total != current || len(page.Items) != 1 {
		t.Fatalf("a one-row page of %d current agents: total %d items %d (%v)", current, page.Total, len(page.Items), err)
	}
	requireScanned(t, "a one-row page", rows, 1+3)
}

// A heartbeat stores its runtime state in the one form Go writes, and a
// report of nothing removes the stored state.
func TestRuntimeStateIsStoredCanonically(t *testing.T) {
	f := newFleetFixture(t)
	agent := f.agent("canonical")
	stored := func() (string, bool) {
		var state sql.NullString
		if err := f.store.db.QueryRowContext(t.Context(), `SELECT (labels->'runtime_state')::text FROM agents WHERE id = $1`, agent.ID).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state.String, state.Valid
	}
	zero := 0
	report := &control.AgentRuntimeState{InstalledPolicyID: "pol_x", InstalledPolicyVersion: 0, HookMissesCount: &zero}
	if _, err := f.store.HeartbeatAgent(t.Context(), agent.ID, "online", report); err != nil {
		t.Fatal(err)
	}
	canonical, _ := json.Marshal(report.Normalized())
	var equal bool
	if state, ok := stored(); !ok || f.store.db.QueryRowContext(t.Context(), `SELECT $1::jsonb = $2::jsonb`, state, string(canonical)).Scan(&equal) != nil || !equal {
		t.Fatalf("stored %q, want Go's %s", state, canonical)
	}
	if _, err := f.store.HeartbeatAgent(t.Context(), agent.ID, "online"); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored(); !ok {
		t.Fatal("a heartbeat without a report removed the stored state")
	}
	if _, err := f.store.HeartbeatAgent(t.Context(), agent.ID, "online", &control.AgentRuntimeState{}); err != nil {
		t.Fatal(err)
	}
	if state, ok := stored(); ok {
		t.Fatalf("a report of nothing must remove the state, stored %q", state)
	}
}

// Agents stored before agents had keys are keyed when the store starts, so
// they are searched, ordered and classified like any other.
func TestAgentsStoredBeforeKeysAreKeyedAtStart(t *testing.T) {
	f := newFleetFixture(t)
	if _, err := f.store.db.ExecContext(t.Context(), `
		INSERT INTO agents (id, application_id, environment_id, hostname, alias, runtime, version, status, last_seen_at)
		SELECT 'agt_legacy_' || n, $1, $2, 'İSTANBUL-' || n, CASE WHEN n % 2 = 0 THEN 'Ärzte ' || n ELSE '' END, 'java', '1.2.' || n, 'online', now()
		FROM generate_series(1, 1203) AS n`, f.app.ID, f.env.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.store.EnsureSeedData(t.Context()); err != nil {
		t.Fatal(err)
	}
	var unkeyed, wrong int
	if err := f.store.db.QueryRowContext(t.Context(), `SELECT count(*) FILTER (WHERE search_key IS NULL), count(*) FILTER (WHERE version_key IS NULL) FROM agents WHERE id LIKE 'agt_legacy_%'`).Scan(&unkeyed, &wrong); err != nil || unkeyed != 0 || wrong != 0 {
		t.Fatalf("%d agents left without keys, %d without a version key (%v)", unkeyed, wrong, err)
	}
	page, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, Search: "istanbul-12", Limit: 1})
	if err != nil || page.Total != 15 || page.Items[0].DisplayName() != "İSTANBUL-1201" {
		t.Fatalf("legacy agents are searched and ordered by their keys: total %d, %#v, %v", page.Total, page.Items, err)
	}
}

// An organization preview counts agents in the database and reads only what
// it answers with: one agent in each of many environments comes back as one row
// of counts, and the assignments read are the organization's own and the
// overrides it names, not one per environment.
func TestPreviewReadsCountsAndTheAssignmentChain(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	const environments = 60
	var overridden []control.PolicyScope
	for i := range environments {
		env, err := f.store.CreateEnvironment(f.actor.In(ctx), f.app.ID, control.Environment{Name: fmt.Sprintf("env-%02d", i), Kind: "staging"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.RegisterAgent(ctx, f.app.ID, f.app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: fmt.Sprintf("agent-%02d", i)}); err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			overridden = append(overridden, control.PolicyScope{Kind: control.ScopeEnvironment, ApplicationID: f.app.ID, EnvironmentID: env.ID})
		}
	}
	for _, scope := range overridden {
		f.assign(scope, f.policy.ID, 1)
	}
	other, err := f.store.CreateApplication(f.actor.In(ctx), control.Application{Name: "Elsewhere"})
	if err != nil {
		t.Fatal(err)
	}
	f.assign(control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: other.ID}, f.policy.ID, 1)

	store, rows := countingRows(t, f.store)
	version := 1
	preview, err := store.PreviewPolicyAssignment(ctx, control.AssignmentDraft{Scope: control.PolicyScope{Kind: control.ScopeInstallation}, Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: &version})
	if err != nil || preview.AffectedAgents != environments-len(overridden) || preview.TargetAgents != environments-len(overridden) || len(preview.OverriddenScopes) != 4 {
		t.Fatalf("organization preview: %+v (%v)", preview, err)
	}
	// The four overrides it names, the revision, the target, the counts.
	requireScanned(t, "an organization preview", rows, len(preview.OverriddenScopes)+4)
	rows.reset()
	preview, err = store.PreviewPolicyAssignment(ctx, control.AssignmentDraft{Scope: overridden[0], Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: &version})
	if err != nil || preview.AffectedAgents != 1 {
		t.Fatalf("environment preview: %+v (%v)", preview, err)
	}
	requireScanned(t, "an environment preview", rows, 8)
	rows.reset()

	list, err := store.ListPolicyAssignments(ctx, control.AssignmentQuery{ApplicationID: other.ID})
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("another application's list: %d items (%v)", len(list.Items), err)
	}
	requireScanned(t, "another application's assignment list", rows, 1+2)
}

// Changing an assignment reads the scope, the scopes around it and a yes or no
// about canaries inside it, never the overrides inside: an organization with
// many of them applies a full assignment as fast as one with none, which
// matters because the change holds the organization lock every other
// assignment change waits for.
func TestAssignmentChangesReadNoDescendantOverrides(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	const overrides = 120
	for i := range overrides {
		env, err := f.store.CreateEnvironment(f.actor.In(ctx), f.app.ID, control.Environment{Name: fmt.Sprintf("override-%03d", i), Kind: "staging"})
		if err != nil {
			t.Fatal(err)
		}
		f.assign(control.PolicyScope{Kind: control.ScopeEnvironment, ApplicationID: f.app.ID, EnvironmentID: env.ID}, f.policy.ID, 1)
	}
	store, rows := countingRows(t, f.store)
	change := func(what string, draft control.AssignmentDraft) control.PolicyAssignment {
		t.Helper()
		rows.reset()
		row, err := store.ChangePolicyAssignment(f.actor.In(ctx), draft, f.revision())
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		// The organization's revision, the scope's names, the enclosing rows, the
		// target, the written row.
		requireScanned(t, what+" among "+fmt.Sprint(overrides)+" overrides", rows, 8)
		return row
	}
	organization := control.PolicyScope{Kind: control.ScopeInstallation}
	change("a full organization assignment", control.AssignmentDraft{Scope: organization, Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)})
	change("a full application assignment", control.AssignmentDraft{Scope: f.applicationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(1)})
	change("unassigning the application", control.AssignmentDraft{Scope: f.applicationScope(), Action: control.UnassignPolicy})

	// A canary asks whether a canary runs inside, which none does.
	second := f.newPolicy("Second")
	canary := change("a canary of the organization", control.AssignmentDraft{Scope: organization, Action: control.AssignPolicy, PolicyID: new(second.ID), Version: new(1), CanaryPercent: new(30)})
	if canary.CanaryPercent != 30 {
		t.Fatalf("the canary was stored as %d%%", canary.CanaryPercent)
	}
	rows.reset()
	if _, err := store.ChangePolicyAssignment(f.actor.In(ctx), control.AssignmentDraft{Scope: f.applicationScope(), Action: control.AssignPolicy, PolicyID: new(second.ID), Version: new(1), CanaryPercent: new(20)}, f.revision()); err == nil {
		t.Fatal("a canary under a canary was accepted")
	}
	requireScanned(t, "a refused canary", rows, 8)
}

// A metrics scrape reads one row per application, environment and status,
// however many agents there are.
func TestAgentStatusGroupsAreAggregatedInSQL(t *testing.T) {
	f := newFleetFixture(t)
	for i := range 50 {
		agent := f.agent(fmt.Sprintf("grouped-%d", i))
		if i%10 == 0 {
			if _, err := f.store.HeartbeatAgent(t.Context(), agent.ID, " Degraded "); err != nil {
				t.Fatal(err)
			}
		}
	}
	store, rows := countingRows(t, f.store)
	groups, err := store.AgentStatusGroups(t.Context(), tenancy.All())
	if err != nil || len(groups) != 2 {
		t.Fatalf("groups %+v (%v)", groups, err)
	}
	requireScanned(t, "the status groups of 50 agents", rows, len(groups))
}

// Versions stored before versions had digests are digested a bounded batch at
// a time: their rules documents are each up to half a megabyte.
func TestEarlierVersionsAreDigestedInBatches(t *testing.T) {
	f := newFleetFixture(t)
	const earlier = 2*digestBatch + 5
	if _, err := f.store.db.ExecContext(t.Context(), `
		INSERT INTO policy_versions (policy_id, version, rule_count, rules)
		SELECT $1, n, 1, jsonb_build_array(jsonb_build_object('name', 'r' || n, 'hook', 'command', 'action', 'log', 'severity', 'high', 'expression', 'message contains r' || n))
		FROM generate_series(2, $2::int + 1) AS n`, f.policy.ID, earlier); err != nil {
		t.Fatal(err)
	}
	store, rows := countingRows(t, f.store)
	if _, _, err := store.CreatePolicyVersion(f.actor.In(t.Context()), f.policy.ID, []control.Rule{{Name: "new", Hook: "command", Action: "log", Severity: "high", Expression: "message contains new"}}, ""); err != nil {
		t.Fatal(err)
	}
	var undigested int
	if err := f.store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM policy_versions WHERE policy_id = $1 AND rules_digest IS NULL`, f.policy.ID).Scan(&undigested); err != nil || undigested != 0 {
		t.Fatalf("%d versions left undigested (%v)", undigested, err)
	}
	// Every earlier version's rules were read, and no statement returned more
	// than a batch of them.
	if rows.total() < earlier || rows.most() != digestBatch {
		t.Fatalf("%d earlier versions: %d rows scanned, at most %d in one statement, want a batch of %d at most:%s", earlier, rows.total(), rows.most(), digestBatch, rows.describe())
	}
}

// A version number past the integer column is refused before it reaches the
// driver, which would fail to encode it.
func TestVersionsPastTheColumnNeverReachTheDatabase(t *testing.T) {
	f := newFleetFixture(t)
	store, rows := countingRows(t, f.store)
	if _, err := store.GetPolicyVersion(t.Context(), f.policy.ID, control.MaxPolicyVersion+1); !errors.Is(err, control.ErrNotFound) || rows.statementCount() != 0 {
		t.Fatalf("a version past the column: %v after %d queries", err, rows.statementCount())
	}
	if _, err := store.GetPolicyVersion(t.Context(), f.policy.ID, control.MaxPolicyVersion); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("the highest version is looked up and missing: %v", err)
	}
	draft := control.AssignmentDraft{Scope: f.applicationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(control.MaxPolicyVersion + 1)}
	var validation control.ValidationError
	rows.reset()
	if _, err := store.PreviewPolicyAssignment(t.Context(), draft); !errors.As(err, &validation) || rows.statementCount() != 0 {
		t.Fatalf("preview of a version past the column: %v", err)
	}
	if _, err := store.ChangePolicyAssignment(f.actor.In(t.Context()), draft, f.revision()); !errors.As(err, &validation) || rows.statementCount() != 0 {
		t.Fatalf("assigning a version past the column: %v", err)
	}
}

// A store keys the agents of its own organization and no one else's: starting
// the first organization's store leaves the second's legacy agents exactly as
// they were, until that organization's store starts.
func TestAgentKeyBackfillStaysInItsOrganization(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	other := inOrganization(t, f.store, "org_backfill_other")
	foreign, err := other.CreateApplication(f.actor.In(ctx), control.Application{Name: "Foreign"})
	if err != nil {
		t.Fatal(err)
	}
	foreignEnv, err := other.CreateEnvironment(f.actor.In(ctx), foreign.ID, control.Environment{Name: "production", Kind: "production"})
	if err != nil {
		t.Fatal(err)
	}
	for _, placed := range []struct{ app, env string }{{f.app.ID, f.env.ID}, {foreign.ID, foreignEnv.ID}} {
		if _, err := f.store.db.ExecContext(ctx, `
			INSERT INTO agents (id, application_id, environment_id, hostname, runtime, version, status, last_seen_at)
			SELECT 'agt_legacy_' || $1::text || '_' || n, $1, $2, 'LEGACY-' || n, 'java', '1.2.' || n, 'online', now()
			FROM generate_series(1, 7) AS n`, placed.app, placed.env); err != nil {
			t.Fatal(err)
		}
	}
	unkeyed := func(applicationID string) (count int) {
		t.Helper()
		if err := f.store.db.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE application_id = $1 AND (search_key IS NULL OR sort_key IS NULL OR version_key IS NULL)`, applicationID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if err := f.store.keyAgents(ctx); err != nil {
		t.Fatal(err)
	}
	if mine, theirs := unkeyed(f.app.ID), unkeyed(foreign.ID); mine != 0 || theirs != 7 {
		t.Fatalf("after the first organization's store keyed its agents: %d of its own left unkeyed, %d of the other's (want 0 and 7)", mine, theirs)
	}
	if err := other.keyAgents(ctx); err != nil {
		t.Fatal(err)
	}
	if got := unkeyed(foreign.ID); got != 0 {
		t.Fatalf("the second organization's store left %d of its agents unkeyed", got)
	}
}

// A version stored before numbers had to start at 1 (zero, negative) is
// history: an allocation never returns it for reuse, never builds on it, and no
// listing shows a version the version endpoint cannot read. The highest number
// a version can have is refused explicitly before it would overflow, while
// resubmitting that version's rules still finds it. The rows are renumbered
// behind the store's back, as an installation that had them would hold them.
func TestLegacyVersionNumbersAreNeverReusedOrBuiltOn(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	renumber := func(policyID string, number int) {
		t.Helper()
		if _, err := f.store.db.ExecContext(ctx, `UPDATE policy_versions SET version = $2 WHERE policy_id = $1 AND version = 1`, policyID, number); err != nil {
			t.Fatal(err)
		}
	}
	other := []control.Rule{{Name: "other", Hook: "command", Action: "log", Severity: "high", Expression: "message contains other"}}
	listed := func(policyID string) ([]int, int) {
		t.Helper()
		policy, err := f.store.GetPolicy(ctx, policyID)
		if err != nil {
			t.Fatal(err)
		}
		var numbers []int
		for _, version := range policy.Versions {
			numbers = append(numbers, version.Version)
		}
		return numbers, policy.LatestVersion
	}

	zero := f.newPolicy("Zero")
	held, err := f.store.GetPolicyVersion(ctx, zero.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	renumber(zero.ID, 0)
	if numbers, latest := listed(zero.ID); len(numbers) != 0 || latest != 0 {
		t.Fatalf("a policy holding only version 0 lists %v, latest %d", numbers, latest)
	}
	if version, created, err := f.store.CreatePolicyVersion(f.actor.In(ctx), zero.ID, held.Rules, ""); err != nil || !created || version.Version != 1 {
		t.Fatalf("the rules of version 0 are not found there: version %d created %v (%v)", version.Version, created, err)
	}

	negative := f.newPolicy("Negative")
	renumber(negative.ID, -3)
	if version, created, err := f.store.CreatePolicyVersion(f.actor.In(ctx), negative.ID, other, ""); err != nil || !created || version.Version != 1 {
		t.Fatalf("the version after -3 is %d (created %v): %v", version.Version, created, err)
	}
	if numbers, latest := listed(negative.ID); !slices.Equal(numbers, []int{1}) || latest != 1 {
		t.Fatalf("a policy that held version -3 lists %v, latest %d", numbers, latest)
	}

	highest := f.newPolicy("Highest")
	held, err = f.store.GetPolicyVersion(ctx, highest.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	renumber(highest.ID, control.MaxPolicyVersion)
	if _, _, err := f.store.CreatePolicyVersion(f.actor.In(ctx), highest.ID, other, ""); !errors.Is(err, control.ErrPolicyVersionsExhausted) {
		t.Fatalf("a version after the highest number: %v", err)
	}
	if version, created, err := f.store.CreatePolicyVersion(f.actor.In(ctx), highest.ID, held.Rules, ""); err != nil || created || version.Version != control.MaxPolicyVersion {
		t.Fatalf("the rules of the highest version are found there: version %d created %v (%v)", version.Version, created, err)
	}
	if numbers, latest := listed(highest.ID); !slices.Equal(numbers, []int{control.MaxPolicyVersion}) || latest != control.MaxPolicyVersion {
		t.Fatalf("the highest version stays: %v, latest %d", numbers, latest)
	}
}
