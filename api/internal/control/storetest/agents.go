package storetest

import (
	"errors"
	"reflect"
	"testing"
	"time"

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

// RegistrationStoresOnlyWhatItRegisters checks that a registration keeps the
// members it states (environment, host name, runtime, version) and takes
// everything else from the server, whatever the caller's value held, and that
// the caller's value is never the stored one: a runtime state pointer the
// caller keeps and changes afterwards reaches no agent.
func RegistrationStoresOnlyWhatItRegisters(t *testing.T, store control.Store, actorID string) {
	f := newFleet(t, store, actorID)
	ctx := t.Context()
	app, env := f.application("Registered")
	state := &control.AgentRuntimeState{InstalledPolicyID: "pol_caller"}
	input := control.Agent{
		ID: "agt_chosen", EnvironmentID: env.ID, Hostname: "host-1", Runtime: "java", Version: "1.4.0",
		Alias: "caller alias", Status: "disabled", LastSeenAt: time.Unix(1, 0), RegisteredAt: time.Unix(1, 0), IgnoredAt: time.Unix(1, 0), RuntimeState: state,
	}
	registered, err := store.RegisterAgent(ctx, app.ID, app.Secret, input)
	if err != nil {
		t.Fatal(err)
	}
	state.InstalledPolicyID = "pol_changed_afterwards"
	for label, agent := range map[string]control.Agent{"returned": registered, "stored": viewAgent(t, store, registered.ID)} {
		if agent.ID == "agt_chosen" || agent.Alias != "" || agent.Status != "online" || !agent.IgnoredAt.IsZero() || agent.RuntimeState != nil ||
			agent.LastSeenAt.Year() < 2000 || agent.RegisteredAt.Year() < 2000 || agent.Hostname != "host-1" || agent.Runtime != "java" || agent.Version != "1.4.0" {
			t.Fatalf("the %s agent took server-owned members from the caller: %#v", label, agent)
		}
	}
}

func viewAgent(t *testing.T, store control.Store, agentID string) control.Agent {
	t.Helper()
	view, err := store.GetAgent(t.Context(), agentID)
	if err != nil {
		t.Fatal(err)
	}
	return view.Agent
}
