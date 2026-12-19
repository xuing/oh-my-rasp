// Package storetest holds behaviour every control.Store must share. Each
// check runs against the memory store in unit tests and against Postgres in
// integration tests, so the two cannot drift apart.
package storetest

import (
	"errors"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// UniqueNames checks that duplicate names and emails are rejected with the
// shared conflicts, and that a deleted application's name can be used again. Names carry a fresh suffix
// so the check can rerun against a persistent database.
func UniqueNames(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	suffix := control.NewID("uniq")

	appName := "Payments " + suffix
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: appName})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	_, err = store.CreateApplication(ctx, actorID, control.Application{Name: appName})
	requireConflict(t, "duplicate application name", err, control.ErrApplicationNameTaken)

	other, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Ledger " + suffix})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	if _, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "production"}); err != nil {
		t.Fatalf("create environment: %v", err)
	}
	_, err = store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "production"})
	requireConflict(t, "duplicate environment name", err, control.ErrEnvironmentNameTaken)
	if _, err := store.CreateEnvironment(ctx, actorID, other.ID, control.Environment{Name: "production"}); err != nil {
		t.Fatalf("an environment name is scoped to its application: %v", err)
	}

	policyName := "Baseline " + suffix
	if _, err := store.CreatePolicy(ctx, actorID, control.PolicySet{Name: policyName}); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	_, err = store.CreatePolicy(ctx, actorID, control.PolicySet{Name: policyName + " "})
	requireConflict(t, "duplicate policy name", err, control.ErrPolicyNameTaken)

	email := suffix + "@example.test"
	user := control.User{Name: "Reviewer", Email: email, Roles: []control.Role{control.RoleViewer}}
	if _, err := store.CreateUser(ctx, actorID, user, "reviewer-password"); err != nil {
		t.Fatalf("create user: %v", err)
	}
	user.Email = strings.ToUpper(email)
	_, err = store.CreateUser(ctx, actorID, user, "reviewer-password")
	requireConflict(t, "duplicate email in another case", err, control.ErrUserEmailTaken)

	if err := store.DeleteApplication(ctx, actorID, app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	if _, err := store.CreateApplication(ctx, actorID, control.Application{Name: appName}); err != nil {
		t.Fatalf("a deleted application's name must be reusable: %v", err)
	}
}

func requireConflict(t *testing.T, what string, err error, want control.ConflictError) {
	t.Helper()
	var conflict control.ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("%s: expected %#v, got %v", what, want, err)
	}
	if conflict != want {
		t.Fatalf("%s: expected %#v, got %#v", what, want, conflict)
	}
}
