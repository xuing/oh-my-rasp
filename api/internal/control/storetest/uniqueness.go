// Package storetest holds behaviour a control.Store must have, written once
// against the interface, and the helpers every test uses to call the store
// the way the edge does (SignIn, AsAgent). The Postgres store runs the checks
// in its integration tests.
package storetest

import (
	"errors"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// UniqueNames checks that duplicate names are rejected with the
// shared conflicts, that names are compared after trimming, and that a
// deleted application's name can be used again. Names carry a fresh suffix
// so the check can rerun against a persistent database.
func UniqueNames(t *testing.T, store control.Store, admin Actor) {
	t.Helper()
	ctx := t.Context()
	suffix := control.NewID("uniq")

	appName := "Payments " + suffix
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: appName})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	_, err = store.CreateApplication(admin.In(ctx), control.Application{Name: appName})
	requireConflict(t, "duplicate application name", err, control.ErrApplicationNameTaken)

	other, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Ledger " + suffix})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	if _, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "production"}); err != nil {
		t.Fatalf("create environment: %v", err)
	}
	_, err = store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: "production"})
	requireConflict(t, "duplicate environment name", err, control.ErrEnvironmentNameTaken)
	if _, err := store.CreateEnvironment(admin.In(ctx), other.ID, control.Environment{Name: "production"}); err != nil {
		t.Fatalf("an environment name is scoped to its application: %v", err)
	}

	policyName := "Baseline " + suffix
	if _, err := store.CreatePolicy(admin.In(ctx), control.PolicyDraft{Name: policyName}); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	_, err = store.CreatePolicy(admin.In(ctx), control.PolicyDraft{Name: policyName})
	requireConflict(t, "duplicate policy name", err, control.ErrPolicyNameTaken)

	if err := store.DeleteApplication(admin.In(ctx), app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	if _, err := store.CreateApplication(admin.In(ctx), control.Application{Name: appName}); err != nil {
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
