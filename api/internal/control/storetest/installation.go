package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// AgentsResolveTheInstallationPolicy checks that agents of two applications,
// registering, heartbeating and pulling at once, each resolve the
// installation-wide policy; that credentials naming an agent the installation
// does not hold answer agent_not_found, never the plain not-found the daemon
// reads as a withdrawn policy; and that every fleet count agrees with the list
// and leaves out the agents of a deleted application.
func AgentsResolveTheInstallationPolicy(t *testing.T, store control.Store, admin Actor) {
	f := newFleet(t, store, admin)
	policy := f.policy("Installation", "")
	f.assign(full(control.PolicyScope{Kind: control.ScopeInstallation}, policy.ID, 1))
	type tenant struct {
		app control.Application
		env control.Environment
	}
	var tenants [2]tenant
	for i := range tenants {
		tenants[i].app, tenants[i].env = f.application(fmt.Sprintf("Tenant %d", i))
	}

	agents := [2][]control.Agent{}
	reporting := [2]context.Context{AsAgentOf(t, store, tenants[0].app), AsAgentOf(t, store, tenants[1].app)}
	var wg sync.WaitGroup
	errs := make(chan error, 2*8)
	for i, tn := range tenants {
		wg.Go(func() {
			for n := range 8 {
				agent, err := RegisterAgent(t.Context(), store, tn.app.ID, tn.app.Secret, control.Agent{EnvironmentID: tn.env.ID, Hostname: fmt.Sprintf("tenant-%d-%d", i, n), Version: "1.4.0"})
				if err != nil {
					errs <- fmt.Errorf("tenant %d: register: %w", i, err)
					return
				}
				beat, err := store.HeartbeatAgent(reporting[i], agent.ID, "online")
				if err != nil {
					errs <- fmt.Errorf("tenant %d: heartbeat: %w", i, err)
					return
				}
				pulled, err := store.GetAgentPolicy(t.Context(), agent.ID)
				if err != nil {
					errs <- fmt.Errorf("tenant %d: pull: %w", i, err)
					return
				}
				for what, got := range map[string]string{"registration": effectiveID(agent.Effective), "heartbeat": effectiveID(beat.Effective), "pull": pulled.PolicyID} {
					if got != policy.ID {
						errs <- fmt.Errorf("tenant %d: %s resolved %q, want the installation's %q", i, what, got, policy.ID)
						return
					}
				}
				agents[i] = append(agents[i], agent)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	ctx := t.Context()
	own := tenants[0]
	if _, err := store.AuthorizeAgent(ctx, own.app.ID, own.app.Secret, "", "agt_missing"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("credentials naming an unknown agent: expected ErrAgentNotFound, got %v", err)
	}
	if _, err := store.HeartbeatAgent(reporting[0], "agt_missing", "online"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("heartbeat of an unknown agent: expected ErrAgentNotFound, got %v", err)
	}
	if document, err := store.GetAgentPolicy(ctx, "agt_missing"); !errors.Is(err, control.ErrAgentNotFound) || document.PolicyID != "" {
		t.Fatalf("pull of an unknown agent: expected ErrAgentNotFound and no policy, got %q, %v", document.PolicyID, err)
	}

	gone, goneEnv := f.application("Gone")
	f.agent(gone, goneEnv, "gone-1")
	if err := store.DeleteApplication(admin.In(ctx), gone.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	live := len(agents[0]) + len(agents[1])
	page, err := store.ListAgents(ctx, control.AgentQuery{IncludeIgnored: true, Scope: tenancy.All()})
	if err != nil || page.Total != live {
		t.Fatalf("an unrestricted list holds the %d live agents: %d, %v", live, page.Total, err)
	}
	health, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.All()})
	if err != nil || health.Total != live || health.Online != live {
		t.Fatalf("fleet health counts %d agents, %d online, want %d of both: %v", health.Total, health.Online, live, err)
	}
	counted := 0
	groups, err := store.AgentStatusGroups(ctx, tenancy.All())
	for _, group := range groups {
		counted += group.Agents
		if group.ApplicationID == gone.ID {
			t.Fatalf("a status group of the deleted application %s", gone.ID)
		}
	}
	if err != nil || counted != live {
		t.Fatalf("status groups hold %d agents, want %d: %v", counted, live, err)
	}
	for i, tn := range tenants {
		scoped, err := store.FleetHealth(ctx, control.AgentQuery{Scope: tenancy.Only(tn.app.ID)})
		if want := len(agents[i]); err != nil || scoped.Total != want {
			t.Fatalf("fleet health scoped to application %d counts %d agents, want %d: %v", i, scoped.Total, want, err)
		}
	}
}

func effectiveID(effective *control.EffectivePolicy) string {
	if effective == nil {
		return ""
	}
	return effective.PolicyID
}
