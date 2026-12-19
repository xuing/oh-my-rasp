package postgres

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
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
