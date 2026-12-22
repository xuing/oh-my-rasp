package postgres

import (
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/declarative"
)

// No scope comes to run a version with a rule that reads the container's URI,
// whichever change would bring it there: an agent that does not know the member
// would read the application's URI instead.
func TestVersionsReadingTheContainerURIAreNotAssigned(t *testing.T) {
	store, admin := openStore(t)
	f := newFleet(t, store, admin)
	rule := control.Rule{Type: "declarative", Name: "Hold report", Hook: "request", Action: "block", Severity: "high",
		When: []declarative.Predicate{{Field: "request.uri", Op: "equals", Value: "/reports/review-only"}}}
	policy, err := store.CreatePolicy(admin.In(t.Context()), control.PolicyDraft{Name: "Report routes", Rules: []control.Rule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	for i, source := range []string{"container", "wrapper"} {
		rule.URISource = source
		version, _, err := store.CreatePolicyVersion(admin.In(t.Context()), policy.ID, []control.Rule{rule}, "", i+1)
		if err != nil || version.Rules[0].URISource != source {
			t.Fatalf("version with source %s: %#v (%v)", source, version, err)
		}
	}

	first := f.assign(full(installation, policy.ID, 1))
	refused := func(label string, draft control.AssignmentDraft, path string) {
		t.Helper()
		_, err := f.change(draft)
		requireField(t, label, err, path, control.FieldNotAllowed)
		_, err = store.PreviewPolicyAssignment(admin.In(t.Context()), draft)
		requireField(t, label+" preview", err, path, control.FieldNotAllowed)
	}
	refused("assign", full(installation, policy.ID, 2), "/version")
	refused("canary", canary(installation, policy.ID, 2, 10), "/version")
	f.assign(full(installation, policy.ID, 3))
	if _, err := store.db.ExecContext(t.Context(), `UPDATE policy_versions SET rules = jsonb_set(rules, '{0,uriSource}', '"container"') WHERE policy_id = $1 AND version = 1`, policy.ID); err != nil {
		t.Fatal(err)
	}
	refused("restore", control.AssignmentDraft{Scope: installation, Action: control.RestoreAssignment, AssignmentID: new(first.ID)}, "/assignment_id")

	list, err := store.ListPolicyAssignments(admin.In(t.Context()), control.AssignmentQuery{})
	if err != nil || len(list.Items) != 1 || list.Items[0].Target.Version != 3 {
		t.Fatalf("a refused change changed what runs: %#v (%v)", list, err)
	}
}
