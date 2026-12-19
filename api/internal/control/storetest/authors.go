package storetest

import (
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// AuthorsAreRecordedAtWriteTime checks that a version's author and an
// assignment's actor are the user id and the email the account had when they
// wrote, through an email change and the account's deletion. changeEmail and
// deleteUser change the account behind the store's back, as the users area
// does.
func AuthorsAreRecordedAtWriteTime(t *testing.T, store control.Store, actorID string, changeEmail func(userID string, email string), deleteUser func(userID string)) {
	ctx := t.Context()
	email := "author-" + strings.ToLower(control.NewID("x")) + "@example.com"
	author, err := store.CreateUser(ctx, actorID, control.User{Email: email, Name: "Author", Roles: []control.Role{control.RoleAdmin}}, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("create author: %v", err)
	}
	writer := newFleet(t, store, author.ID)
	policy := writer.policy("Authored", "")
	writer.version(policy.ID, logRule("second"))
	writer.assign(full(organization, policy.ID, 2))

	want := control.RecordedActor{Kind: control.ActorUser, ID: author.ID, Email: email}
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
		history, err := store.ListPolicyAssignmentHistory(ctx, control.AssignmentHistoryQuery{Scope: organization, Limit: 5})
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
	deleteUser(author.ID)
	check("after the account was deleted")
}
