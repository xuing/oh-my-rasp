package storetest

import (
	"errors"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// MisplacedAgentsAreUnavailable checks the state the agents table can hold
// that no request can create: an agent whose application and environment both
// exist, but the environment is another application's. Authentication, a
// heartbeat and a pull each answer it as a failure of the server, never as
// agent_not_found (the daemon re-registers) or a bare not-found (it reads the
// policy as withdrawn), and a heartbeat records nothing. Agents beside it are
// unaffected, and moving the agent back repairs it. misplace stores the agent
// under the environment, bypassing the store as only a database can.
func MisplacedAgentsAreUnavailable(t *testing.T, store control.Store, admin Actor, misplace func(agentID string, environmentID string)) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Placed")
	_, foreignEnv := f.application("Elsewhere")
	policy := f.policy("Placed", "")
	f.assign(full(installation, policy.ID, 1))
	agent, neighbour := f.agent(app, env, "misplaced"), f.agent(app, env, "neighbour")
	reporting := AsAgentOf(t, store, app)

	requireInconsistent := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, control.ErrInconsistentPlacement) || !errors.Is(err, control.ErrUnavailable) || errors.Is(err, control.ErrNotFound) {
			t.Fatalf("%s: expected the inconsistent placement, a failure that is no not-found, got %v", label, err)
		}
	}
	misplace(agent.ID, foreignEnv.ID)
	_, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", agent.ID)
	requireInconsistent("authentication", err)
	_, err = store.HeartbeatAgent(reporting, agent.ID, "degraded")
	requireInconsistent("heartbeat", err)
	document, err := store.GetAgentPolicy(ctx, agent.ID)
	requireInconsistent("pull", err)
	if document.PolicyID != "" {
		t.Fatalf("pull: a failed pull carries no policy, got %q", document.PolicyID)
	}
	if view, err := store.GetAgent(ctx, agent.ID); err != nil || view.Status != "online" {
		t.Fatalf("a refused heartbeat records nothing: status %q, %v", view.Status, err)
	}
	if _, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", neighbour.ID); err != nil {
		t.Fatalf("a neighbour in the same application authenticates: %v", err)
	}
	if document, err := store.GetAgentPolicy(ctx, neighbour.ID); err != nil || document.PolicyID != policy.ID {
		t.Fatalf("a neighbour pulls its policy: %q, %v", document.PolicyID, err)
	}
	// Configuration resolution names a scope, not an agent: a pair that is not
	// one is not found, and a pull never reaches it with one.
	if _, err := store.ResolveApplicationConfig(ctx, app.ID, foreignEnv.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("configuration of another application's environment: expected ErrNotFound, got %v", err)
	}

	misplace(agent.ID, env.ID)
	if _, err := store.AuthorizeAgent(ctx, app.ID, app.Secret, "", agent.ID); err != nil {
		t.Fatalf("authentication after the repair: %v", err)
	}
	if beat, err := store.HeartbeatAgent(reporting, agent.ID, "degraded"); err != nil || beat.Status != "degraded" {
		t.Fatalf("heartbeat after the repair: %q, %v", beat.Status, err)
	}
	if document, err := store.GetAgentPolicy(ctx, agent.ID); err != nil || document.PolicyID != policy.ID {
		t.Fatalf("pull after the repair: %q, %v", document.PolicyID, err)
	}
}
