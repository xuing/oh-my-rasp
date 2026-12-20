package storetest

import (
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// LastSeenNeverGoesBack checks that a heartbeat stamped earlier than what the
// agent last reported, as a clock that steps back stamps it, leaves the agent
// last seen when it was. A report carries nothing the server could order it
// by but its arrival, so the one that arrives last still replaces the status
// and runtime state whole; only the time is held. setNow sets the store's
// clock.
func LastSeenNeverGoesBack(t *testing.T, store control.Store, admin Actor, setNow func(time.Time)) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	start := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	setNow(start)
	app, env := f.application("Clock")
	agent := f.agent(app, env, "stepping")
	reporting := AsAgentOf(t, store, app)
	beat := func(at time.Time, status string, state *control.AgentRuntimeState) control.AgentView {
		t.Helper()
		setNow(at)
		if _, err := store.HeartbeatAgent(reporting, agent.ID, status, state); err != nil {
			t.Fatalf("heartbeat at %s: %v", at.Format(time.TimeOnly), err)
		}
		view, err := store.GetAgent(ctx, agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	require := func(label string, view control.AgentView, lastSeen time.Time, status string, installed string) {
		t.Helper()
		got := ""
		if view.RuntimeState != nil {
			got = view.RuntimeState.InstalledPolicyID
		}
		if !view.LastSeenAt.Equal(lastSeen) || view.Status != status || got != installed {
			t.Fatalf("%s: last seen %s, status %q, installed %q; want %s, %q, %q", label, view.LastSeenAt.UTC().Format(time.TimeOnly), view.Status, got, lastSeen.Format(time.TimeOnly), status, installed)
		}
	}

	later := start.Add(time.Minute)
	require("a heartbeat", beat(later, "online", &control.AgentRuntimeState{InstalledPolicyID: "pol_new"}), later, "online", "pol_new")
	require("a heartbeat stamped before the last one", beat(start.Add(10*time.Second), "degraded", &control.AgentRuntimeState{InstalledPolicyID: "pol_arrived_last"}),
		later, "degraded", "pol_arrived_last")
	require("a heartbeat stamped at the last one", beat(later, "online", nil), later, "online", "pol_arrived_last")
	after := start.Add(2 * time.Minute)
	require("a heartbeat after", beat(after, "online", nil), after, "online", "pol_arrived_last")
}
