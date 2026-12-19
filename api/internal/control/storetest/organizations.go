package storetest

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// OrganizationsKeepTheirAgents checks that a store resolves agents inside its
// own organization only. own and other are stores of two organizations, each
// with an organization-wide policy of its own; agents register, heartbeat and
// pull in both at once, and each resolves its own organization's policy. An
// agent or credential of the other organization is unknown: authentication
// fails, and a pull answers agent_not_found, never the plain not-found the
// daemon reads as a withdrawn policy.
func OrganizationsKeepTheirAgents(t *testing.T, own control.Store, other control.Store, actorID string) {
	type tenant struct {
		fleet
		app    control.Application
		env    control.Environment
		policy control.Policy
	}
	tenants := [2]tenant{}
	for i, store := range []control.Store{own, other} {
		f := newFleet(t, store, actorID)
		app, env := f.application(fmt.Sprintf("Tenant %d", i))
		policy := f.policy(fmt.Sprintf("Tenant %d", i), "")
		f.assign(full(organization, policy.ID, 1))
		tenants[i] = tenant{fleet: f, app: app, env: env, policy: policy}
	}

	agents := [2][]control.Agent{}
	var wg sync.WaitGroup
	errs := make(chan error, 2*8)
	for i := range tenants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tn := tenants[i]
			for n := range 8 {
				agent, err := tn.store.RegisterAgent(t.Context(), tn.app.ID, tn.app.Secret, control.Agent{EnvironmentID: tn.env.ID, Hostname: fmt.Sprintf("tenant-%d-%d", i, n), Version: "1.4.0"})
				if err != nil {
					errs <- fmt.Errorf("tenant %d: register: %w", i, err)
					return
				}
				beat, err := tn.store.HeartbeatAgent(t.Context(), agent.ID, "online")
				if err != nil {
					errs <- fmt.Errorf("tenant %d: heartbeat: %w", i, err)
					return
				}
				pulled, err := tn.store.GetAgentPolicy(t.Context(), agent.ID)
				if err != nil {
					errs <- fmt.Errorf("tenant %d: pull: %w", i, err)
					return
				}
				for what, got := range map[string]string{"registration": effectiveID(agent.Effective), "heartbeat": effectiveID(beat.Effective), "pull": pulled.PolicyID} {
					if got != tn.policy.ID {
						errs <- fmt.Errorf("tenant %d: %s resolved %q, want its own organization's %q", i, what, got, tn.policy.ID)
						return
					}
				}
				agents[i] = append(agents[i], agent)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	ctx := t.Context()
	foreign, foreignAgent := tenants[1], agents[1][0]
	if _, err := own.RegisterAgent(ctx, foreign.app.ID, foreign.app.Secret, control.Agent{EnvironmentID: foreign.env.ID, Hostname: "intruder", Version: "1.4.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering with another organization's credentials: expected ErrUnauthorized, got %v", err)
	}
	if err := own.AuthorizeAgent(ctx, foreign.app.ID, foreign.app.Secret, foreign.env.ID, foreignAgent.ID); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("authenticating with another organization's credentials: expected ErrUnauthorized, got %v", err)
	}
	if err := own.AuthorizeAgent(ctx, tenants[0].app.ID, tenants[0].app.Secret, "", foreignAgent.ID); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("own credentials naming another organization's agent: expected ErrAgentNotFound, got %v", err)
	}
	if _, err := own.HeartbeatAgent(ctx, foreignAgent.ID, "online"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("heartbeat of another organization's agent: expected ErrAgentNotFound, got %v", err)
	}
	if document, err := own.GetAgentPolicy(ctx, foreignAgent.ID); !errors.Is(err, control.ErrAgentNotFound) || document.PolicyID != "" {
		t.Fatalf("pull of another organization's agent: expected ErrAgentNotFound and no policy, got %q, %v", document.PolicyID, err)
	}
	page, err := own.ListAgents(ctx, control.AgentQuery{IncludeIgnored: true})
	if err != nil || page.Total != len(agents[0]) {
		t.Fatalf("an unrestricted list holds this organization's %d agents only: %d, %v", len(agents[0]), page.Total, err)
	}

	// Every count agrees with the list: an organization's overview and status
	// groups hold its own agents, and none of an application deleted from it.
	gone, goneEnv := tenants[0].application("Gone")
	tenants[0].agent(gone, goneEnv, "gone-1")
	if err := own.DeleteApplication(ctx, actorID, gone.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}
	for i, store := range []control.Store{own, other} {
		overview, err := store.Overview(ctx)
		if want := len(agents[i]); err != nil || overview.AgentCount != want || overview.OnlineAgents != want {
			t.Fatalf("organization %d: the overview counts %d agents, %d online, want %d of both: %v", i, overview.AgentCount, overview.OnlineAgents, want, err)
		}
		scoped, err := store.Overview(ctx, control.OverviewQuery{Scope: tenancy.Scope{tenants[i].app.ID}})
		if want := len(agents[i]); err != nil || scoped.AgentCount != want {
			t.Fatalf("organization %d: an overview scoped to its application counts %d agents, want %d: %v", i, scoped.AgentCount, want, err)
		}
		groups, err := store.AgentStatusGroups(ctx, nil)
		counted := 0
		for _, group := range groups {
			counted += group.Agents
			if group.ApplicationID != tenants[i].app.ID {
				t.Fatalf("organization %d: a status group of application %s", i, group.ApplicationID)
			}
		}
		if err != nil || counted != len(agents[i]) {
			t.Fatalf("organization %d: status groups hold %d agents, want %d: %v", i, counted, len(agents[i]), err)
		}
	}
}

func effectiveID(effective *control.EffectivePolicy) string {
	if effective == nil {
		return ""
	}
	return effective.PolicyID
}
