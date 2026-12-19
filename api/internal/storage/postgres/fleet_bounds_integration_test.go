package postgres

import (
	"fmt"
	"testing"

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

// Fleet reads cut their rows in the database: a page reads a page of agents, a
// preview reads one row per application and environment, and a policy lists
// the assignments that use it.
func TestFleetReadsAreBoundedInSQL(t *testing.T) {
	f := newFleetFixture(t)
	f.assign(f.applicationScope(), f.policy.ID, 1)
	const agents = 40
	for i := range agents {
		f.agent(fmt.Sprintf("bounded-%d", i))
	}
	rows := map[string]int{}
	f.store.afterQuery = func(name string, n int) { rows[name] = n }

	page, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, Limit: 7, Offset: 5})
	if err != nil || page.Total != agents || len(page.Items) != 7 || rows["agents"] != 7 {
		t.Fatalf("a page of 7 of %d reads 7 rows: total %d items %d rows %v, %v", agents, page.Total, len(page.Items), rows, err)
	}
	filtered, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, PolicyStatuses: []string{control.PolicyUnknown}, Limit: 3})
	if err != nil || filtered.Total != agents || len(filtered.Items) != 3 || rows["agents"] != 3 {
		t.Fatalf("a filter is applied before the page: total %d items %d rows %v, %v", filtered.Total, len(filtered.Items), rows, err)
	}
	next := f.newPolicy("Next")
	preview, err := f.store.PreviewPolicyAssignment(t.Context(), control.AssignmentDraft{Scope: f.applicationScope(), Action: control.AssignPolicy, PolicyID: next.ID, Version: new(1), CanaryPercent: new(30)})
	if err != nil || rows["preview.groups"] != 1 {
		t.Fatalf("a preview reads one row per placement, not per agent: %v, %v", rows, err)
	}
	inCanary := 0
	list, err := f.store.ListAgents(t.Context(), control.AgentQuery{ApplicationID: f.app.ID, Limit: agents})
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range list.Items {
		if control.CanaryBucket(agent.ID) < 30 {
			inCanary++
		}
	}
	if preview.AffectedAgents != agents || preview.TargetAgents != inCanary || preview.BaselineAgents != agents-inCanary {
		t.Fatalf("the preview counts %d agents of which %d in the canary: %#v", agents, inCanary, preview)
	}
	if _, err := f.store.GetPolicy(t.Context(), f.policy.ID); err != nil || rows["policy.assignments"] != 1 {
		t.Fatalf("a policy reads the assignments that use it: %v, %v", rows, err)
	}
	policies, err := f.store.ListPolicies(t.Context(), control.PolicyQuery{})
	if err != nil || rows["policies"] != len(policies) {
		t.Fatalf("policies are listed once each: %v, %v", rows, err)
	}
	if _, read := rows["agents.versions"]; read {
		t.Fatalf("version statuses are not read unless asked for: %v", rows)
	}
}
