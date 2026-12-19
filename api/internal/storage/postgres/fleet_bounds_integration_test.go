package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// The database buckets agents for the canary with a function of its own, so the
// views and previews it classifies agree with what an agent resolves in Go.
func TestCanaryBucketInSQLMatchesTheResolver(t *testing.T) {
	store, _ := openFreshStore(t)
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

// Fleet reads cut their rows in the database: a page reads a page of agents,
// and a policy lists the assignments that use it. Every row a query hands Go
// is counted.
func TestFleetReadsAreBoundedInSQL(t *testing.T) {
	f := newFleetFixture(t)
	f.assign(f.applicationScope(), f.policy.ID, 1)
	const agents = 40
	for i := range agents {
		f.agent(fmt.Sprintf("bounded-%d", i))
	}
	rows := map[string]int{}
	f.store.afterQuery = func(name string, n int) { rows[name] += n }
	read := func() map[string]int { defer clear(rows); return maps.Clone(rows) }

	page, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, Limit: 7, Offset: 5})
	if got := read(); err != nil || page.Total != agents || len(page.Items) != 7 || !maps.Equal(got, map[string]int{"agents": 7, "agents.count": 1, "agents.minimum_version": 1}) {
		t.Fatalf("a page of 7 of %d reads 7 rows and a count: total %d items %d rows %v, %v", agents, page.Total, len(page.Items), got, err)
	}
	filtered, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, PolicyStatuses: []string{control.PolicyUnknown}, Limit: 3})
	if got := read(); err != nil || filtered.Total != agents || len(filtered.Items) != 3 || !maps.Equal(got, map[string]int{"agents": 3, "agents.count": 1, "agents.minimum_version": 1}) {
		t.Fatalf("a filter is applied before the page: total %d items %d rows %v, %v", filtered.Total, len(filtered.Items), got, err)
	}
	if _, err := f.store.GetPolicy(t.Context(), f.policy.ID); err != nil || read()["policy.assignments"] != 1 {
		t.Fatalf("a policy reads the assignments that use it: %v", err)
	}
	policies, err := f.store.ListPolicies(t.Context(), control.PolicyQuery{})
	if got := read(); err != nil || got["policies"] != len(policies) {
		t.Fatalf("policies are listed once each: %v, %v", got, err)
	}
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
	if _, err := f.store.UpsertSystemSetting(t.Context(), f.actor, control.SystemSetting{Key: control.AgentMinimumVersionKey, Value: map[string]any{"version": "1.0.0"}}); err != nil {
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
	rows := map[string]int{}
	f.store.afterQuery = func(name string, n int) { rows[name] += n }
	page, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, VersionStatuses: []string{control.VersionCurrent}, Limit: 1})
	if want := map[string]int{"agents": 1, "agents.count": 1, "agents.minimum_version": 1}; err != nil || page.Total != current || len(page.Items) != 1 || !maps.Equal(rows, want) {
		t.Fatalf("a one-row page of %d current agents: total %d items %d rows %v, want %v (%v)", current, page.Total, len(page.Items), rows, want, err)
	}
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

// An organization preview counts agents in the database and reads only the
// assignments it is decided against: one agent in each of many environments
// comes back as one row of counts, and the assignments read are the
// organization's own and the nearer ones with a target, not one per
// environment.
func TestPreviewReadsCountsAndTheAssignmentChain(t *testing.T) {
	f := newFleetFixture(t)
	ctx := t.Context()
	const environments = 60
	var overridden []control.PolicyScope
	for i := range environments {
		env, err := f.store.CreateEnvironment(ctx, f.actor, f.app.ID, control.Environment{Name: fmt.Sprintf("env-%02d", i), Kind: "staging"})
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
	other, err := f.store.CreateApplication(ctx, f.actor, control.Application{Name: "Elsewhere"})
	if err != nil {
		t.Fatal(err)
	}
	f.assign(control.PolicyScope{Kind: control.ScopeApplication, ApplicationID: other.ID}, f.policy.ID, 1)

	rows := map[string]int{}
	f.store.afterQuery = func(name string, n int) { rows[name] += n }
	read := func() map[string]int { defer clear(rows); return maps.Clone(rows) }
	version := 1
	preview, err := f.store.PreviewPolicyAssignment(ctx, control.AssignmentDraft{Scope: control.PolicyScope{Kind: control.ScopeOrganization}, Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: &version})
	if got, want := read(), map[string]int{"preview.agents": 1, "assignments.scope": 4}; err != nil || !maps.Equal(got, want) ||
		preview.AffectedAgents != environments-len(overridden) || preview.TargetAgents != environments-len(overridden) || len(preview.OverriddenScopes) != 4 {
		t.Fatalf("organization preview: rows %v, want %v; %+v (%v)", got, want, preview, err)
	}
	preview, err = f.store.PreviewPolicyAssignment(ctx, control.AssignmentDraft{Scope: overridden[0], Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: &version})
	if got, want := read(), map[string]int{"preview.agents": 1, "assignments.scope": 1}; err != nil || !maps.Equal(got, want) || preview.AffectedAgents != 1 {
		t.Fatalf("environment preview reads its own chain: rows %v, want %v; %+v (%v)", got, want, preview, err)
	}

	list, err := f.store.ListPolicyAssignments(ctx, control.AssignmentQuery{ApplicationID: other.ID})
	if got := read(); err != nil || len(list.Items) != 1 || got["assignments"] != 1 {
		t.Fatalf("another application's list reads its own rows: %d items, rows %v (%v)", len(list.Items), got, err)
	}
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
	rows := map[string]int{}
	f.store.afterQuery = func(name string, n int) { rows[name] += n }
	groups, err := f.store.AgentStatusGroups(t.Context(), nil)
	if err != nil || len(groups) != 2 || !maps.Equal(rows, map[string]int{"agents.status_groups": 2}) {
		t.Fatalf("groups %+v, rows %v (%v)", groups, rows, err)
	}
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
	var batches []int
	f.store.afterQuery = func(name string, n int) {
		if name == "versions.digested" {
			batches = append(batches, n)
		}
	}
	if _, _, err := f.store.CreatePolicyVersion(t.Context(), f.actor, f.policy.ID, []control.Rule{{Name: "new", Hook: "command", Action: "log", Severity: "high", Expression: "message contains new"}}, ""); err != nil {
		t.Fatal(err)
	}
	var undigested int
	if err := f.store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM policy_versions WHERE policy_id = $1 AND rules_digest IS NULL`, f.policy.ID).Scan(&undigested); err != nil || undigested != 0 {
		t.Fatalf("%d versions left undigested (%v)", undigested, err)
	}
	if want := []int{digestBatch, digestBatch, 5}; !slices.Equal(batches, want) {
		t.Fatalf("digested in batches %v, want %v", batches, want)
	}
}

// A version number past the integer column is refused before it reaches the
// driver, which would fail to encode it.
func TestVersionsPastTheColumnNeverReachTheDatabase(t *testing.T) {
	f := newFleetFixture(t)
	queried := 0
	f.store.afterQuery = func(string, int) { queried++ }
	if _, err := f.store.GetPolicyVersion(t.Context(), f.policy.ID, control.MaxPolicyVersion+1); !errors.Is(err, control.ErrNotFound) || queried != 0 {
		t.Fatalf("a version past the column: %v after %d queries", err, queried)
	}
	if _, err := f.store.GetPolicyVersion(t.Context(), f.policy.ID, control.MaxPolicyVersion); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("the highest version is looked up and missing: %v", err)
	}
	draft := control.AssignmentDraft{Scope: f.applicationScope(), Action: control.AssignPolicy, PolicyID: new(f.policy.ID), Version: new(control.MaxPolicyVersion + 1)}
	var validation control.ValidationError
	if _, err := f.store.PreviewPolicyAssignment(t.Context(), draft); !errors.As(err, &validation) {
		t.Fatalf("preview of a version past the column: %v", err)
	}
	if _, err := f.store.ChangePolicyAssignment(t.Context(), f.actor, draft, f.revision()); !errors.As(err, &validation) {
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
	foreign, err := other.CreateApplication(ctx, f.actor, control.Application{Name: "Foreign"})
	if err != nil {
		t.Fatal(err)
	}
	foreignEnv, err := other.CreateEnvironment(ctx, f.actor, foreign.ID, control.Environment{Name: "production", Kind: "production"})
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
	if version, created, err := f.store.CreatePolicyVersion(ctx, f.actor, zero.ID, held.Rules, ""); err != nil || !created || version.Version != 1 {
		t.Fatalf("the rules of version 0 are not found there: version %d created %v (%v)", version.Version, created, err)
	}

	negative := f.newPolicy("Negative")
	renumber(negative.ID, -3)
	if version, created, err := f.store.CreatePolicyVersion(ctx, f.actor, negative.ID, other, ""); err != nil || !created || version.Version != 1 {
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
	if _, _, err := f.store.CreatePolicyVersion(ctx, f.actor, highest.ID, other, ""); !errors.Is(err, control.ErrPolicyVersionsExhausted) {
		t.Fatalf("a version after the highest number: %v", err)
	}
	if version, created, err := f.store.CreatePolicyVersion(ctx, f.actor, highest.ID, held.Rules, ""); err != nil || created || version.Version != control.MaxPolicyVersion {
		t.Fatalf("the rules of the highest version are found there: version %d created %v (%v)", version.Version, created, err)
	}
	if numbers, latest := listed(highest.ID); !slices.Equal(numbers, []int{control.MaxPolicyVersion}) || latest != control.MaxPolicyVersion {
		t.Fatalf("the highest version stays: %v, latest %d", numbers, latest)
	}
}
