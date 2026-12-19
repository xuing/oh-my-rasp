package storetest

import (
	"errors"
	"reflect"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// AgentRegistrationNeedsEnvironment checks that a registration without an
// environment is invalid input naming /environment_id, while one naming an
// environment that does not exist is not found.
func AgentRegistrationNeedsEnvironment(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Registry " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	agent := control.Agent{Hostname: "worker-1", Version: "1.0.0"}

	_, err = store.RegisterAgent(ctx, app.ID, app.Secret, agent)
	var validation control.ValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("missing environment: expected a ValidationError, got %v", err)
	}
	want := []control.FieldError{{Path: "/environment_id", Code: control.FieldRequired, Message: "is required"}}
	if !reflect.DeepEqual(validation.Fields, want) {
		t.Fatalf("missing environment: expected fields %#v, got %#v", want, validation.Fields)
	}

	agent.EnvironmentID = "env_missing"
	_, err = store.RegisterAgent(ctx, app.ID, app.Secret, agent)
	if !errors.Is(err, control.ErrNotFound) || errors.Is(err, control.ErrInvalid) {
		t.Fatalf("unknown environment: expected ErrNotFound, got %v", err)
	}
}
