package storetest

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func listedApplication(t *testing.T, store control.Store, scope tenancy.Scope, id string) (control.Application, bool) {
	t.Helper()
	apps, err := store.ListApplications(t.Context(), scope)
	if err != nil {
		t.Fatalf("list applications: %v", err)
	}
	for _, app := range apps {
		if app.ID == id {
			return app, true
		}
	}
	return control.Application{}, false
}

// ApplicationReads checks what a read shows of an application: its
// environments by name with their kinds, fleet counts of agents that are not
// ignored (online only while the agent reports online), the secret never, and
// only the applications in the caller's scope.
func ApplicationReads(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	created, err := store.CreateApplication(ctx, actorID, control.Application{
		Name:        "Reads " + control.NewID("app"),
		Description: "Shown in lists",
		Environments: []control.Environment{
			{Name: "staging", Kind: control.EnvironmentKindStaging},
			{Name: "production", Kind: control.EnvironmentKindProduction},
		},
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	other, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Reads other " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}
	if created.Secret == "" || created.SecretVersion != 1 || created.SecretPreview != control.SecretPreview(created.Secret) {
		t.Fatalf("create must return the secret once with version 1, got %#v", created)
	}
	if len(created.Environments) != 2 {
		t.Fatalf("create must return its environments, got %#v", created.Environments)
	}

	got, err := store.GetApplication(ctx, created.ID)
	if err != nil {
		t.Fatalf("get application: %v", err)
	}
	if got.Secret != "" || got.SecretPreview != created.SecretPreview || got.SecretVersion != 1 || got.Description != "Shown in lists" {
		t.Fatalf("get must show the preview and never the secret, got %#v", got)
	}
	var names, kinds []string
	for _, env := range got.Environments {
		names, kinds = append(names, env.Name), append(kinds, env.Kind)
		if env.ApplicationID != created.ID || env.ID == "" || env.CreatedAt.IsZero() {
			t.Fatalf("incomplete environment %#v", env)
		}
	}
	if !reflect.DeepEqual(names, []string{"production", "staging"}) || !reflect.DeepEqual(kinds, []string{"production", "staging"}) {
		t.Fatalf("environments must read by name with their kinds, got %v %v", names, kinds)
	}
	if got.Fleet != (control.FleetCounts{}) {
		t.Fatalf("an application without agents has an empty fleet, got %#v", got.Fleet)
	}
	if _, err := store.GetApplication(ctx, "app_missing"); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("unknown application: expected ErrNotFound, got %v", err)
	}

	envID := got.Environments[0].ID
	var agents []control.Agent
	for _, host := range []string{"online-1", "offline-1", "ignored-1"} {
		agent, err := store.RegisterAgent(ctx, created.ID, created.Secret, control.Agent{EnvironmentID: envID, Hostname: host, Version: "1.0.0"})
		if err != nil {
			t.Fatalf("register %s: %v", host, err)
		}
		agents = append(agents, agent)
	}
	if _, err := store.HeartbeatAgent(ctx, agents[1].ID, "offline"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if _, err := store.SetAgentIgnored(ctx, actorID, agents[2].ID, true); err != nil {
		t.Fatalf("ignore agent: %v", err)
	}
	listed, ok := listedApplication(t, store, nil, created.ID)
	if !ok {
		t.Fatal("the application is not listed")
	}
	if listed.Fleet != (control.FleetCounts{Total: 2, Online: 1}) {
		t.Fatalf("fleet counts agents that are not ignored and online ones only, got %#v", listed.Fleet)
	}
	if listed.Secret != "" || len(listed.Environments) != 2 {
		t.Fatalf("list must carry environments and no secret, got %#v", listed)
	}

	if _, ok := listedApplication(t, store, tenancy.Scope{created.ID}, other.ID); ok {
		t.Fatal("an application outside the scope was listed")
	}
	if _, ok := listedApplication(t, store, tenancy.Scope{created.ID}, created.ID); !ok {
		t.Fatal("an application inside the scope was not listed")
	}
	if _, ok := listedApplication(t, store, tenancy.Scope{}, created.ID); ok {
		t.Fatal("an empty scope grants no application")
	}
}

// ApplicationUpdates checks renaming and re-describing an application, and
// renaming, re-kinding and deleting its environments, with the shared
// conflicts: names are unique among live applications and, per application,
// among its environments; an environment with agents is not deleted.
func ApplicationUpdates(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	suffix := control.NewID("upd")
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Update " + suffix, Environments: []control.Environment{
		{Name: "production", Kind: "production"}, {Name: "qa", Kind: "test"},
	}})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	other, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Update other " + suffix})
	if err != nil {
		t.Fatalf("create second application: %v", err)
	}

	name, description := "Renamed "+suffix, "Now described"
	updated, err := store.UpdateApplication(ctx, actorID, app.ID, control.ApplicationPatch{Name: &name, Description: &description})
	if err != nil {
		t.Fatalf("update application: %v", err)
	}
	if updated.Name != name || updated.Description != description || len(updated.Environments) != 2 || updated.Secret != "" {
		t.Fatalf("unexpected updated application %#v", updated)
	}
	onlyDescription := "Only this"
	updated, err = store.UpdateApplication(ctx, actorID, app.ID, control.ApplicationPatch{Description: &onlyDescription})
	if err != nil || updated.Name != name || updated.Description != onlyDescription {
		t.Fatalf("a patch changes only the members it names, got %#v (%v)", updated, err)
	}
	if updated, err = store.UpdateApplication(ctx, actorID, app.ID, control.ApplicationPatch{Name: &name}); err != nil || updated.Name != name {
		t.Fatalf("renaming to the same name is not a conflict, got %#v (%v)", updated, err)
	}
	taken := other.Name
	_, err = store.UpdateApplication(ctx, actorID, app.ID, control.ApplicationPatch{Name: &taken})
	requireConflict(t, "rename to a taken application name", err, control.ErrApplicationNameTaken)
	if _, err := store.UpdateApplication(ctx, actorID, "app_missing", control.ApplicationPatch{Name: &name}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("unknown application: expected ErrNotFound, got %v", err)
	}

	production, qa := updated.Environments[0], updated.Environments[1]
	if production.Name != "production" {
		production, qa = qa, production
	}
	rename := "production"
	_, err = store.UpdateEnvironment(ctx, actorID, app.ID, qa.ID, control.EnvironmentPatch{Name: &rename})
	requireConflict(t, "rename to a taken environment name", err, control.ErrEnvironmentNameTaken)
	staging, kind, custom := "staging", "staging", "custom"
	env, err := store.UpdateEnvironment(ctx, actorID, app.ID, qa.ID, control.EnvironmentPatch{Name: &staging, Kind: &kind})
	if err != nil || env.Name != "staging" || env.Kind != "staging" || env.ID != qa.ID || env.ApplicationID != app.ID {
		t.Fatalf("update environment: %#v (%v)", env, err)
	}
	if env, err = store.UpdateEnvironment(ctx, actorID, app.ID, qa.ID, control.EnvironmentPatch{Kind: &custom}); err != nil || env.Kind != "other" {
		t.Fatalf("a kind outside the enum reads as other, got %#v (%v)", env, err)
	}
	if _, err := store.UpdateEnvironment(ctx, actorID, other.ID, qa.ID, control.EnvironmentPatch{Name: &staging}); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("an environment of another application: expected ErrNotFound, got %v", err)
	}
	if _, err := store.CreateEnvironment(ctx, actorID, other.ID, control.Environment{Name: "production", Kind: "production"}); err != nil {
		t.Fatalf("an environment name is scoped to its application: %v", err)
	}

	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: production.ID, Hostname: "kept-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	err = store.DeleteEnvironment(ctx, actorID, app.ID, production.ID)
	var conflict control.ConflictError
	if !errors.As(err, &conflict) || !errors.Is(err, control.ErrConflict) || conflict != control.ErrEnvironmentInUse(1) || conflict.Field != "" {
		t.Fatalf("an environment with agents: expected the in-use conflict naming 1 agent, got %#v", err)
	}
	if _, err := store.DeleteAgents(ctx, actorID, []string{agent.ID}); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	if err := store.DeleteEnvironment(ctx, actorID, other.ID, production.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("an environment of another application: expected ErrNotFound, got %v", err)
	}
	if err := store.DeleteEnvironment(ctx, actorID, app.ID, production.ID); err != nil {
		t.Fatalf("delete environment: %v", err)
	}
	if err := store.DeleteEnvironment(ctx, actorID, app.ID, production.ID); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("deleting twice: expected ErrNotFound, got %v", err)
	}
	if _, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "production", Kind: "production"}); err != nil {
		t.Fatalf("a deleted environment's name is free again: %v", err)
	}
	owners, err := store.ResourceOwners(ctx, control.ResourceEnvironment, []string{production.ID})
	if err != nil || len(owners) != 0 {
		t.Fatalf("a deleted environment must not resolve, got %v (%v)", owners, err)
	}
}

// SecretRotation checks that a rotation names the version it read: the old
// secret stops working at once, the new one is shown once, a stale version is
// the conflict on /expected_secret_version, and of several rotations racing
// on one version exactly one wins.
func SecretRotation(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{
		Name:         "Rotate " + control.NewID("app"),
		Environments: []control.Environment{{Name: "production", Kind: "production"}},
	})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	envID := app.Environments[0].ID

	rotated, err := store.RotateApplicationSecret(ctx, actorID, app.ID, 1)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.Version != 2 || rotated.Secret == "" || rotated.Secret == app.Secret || rotated.Preview != control.SecretPreview(rotated.Secret) {
		t.Fatalf("unexpected rotation %#v", rotated)
	}
	if _, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: envID, Hostname: "old-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("the old secret must stop working, got %v", err)
	}
	if _, err := store.RegisterAgent(ctx, app.ID, rotated.Secret, control.Agent{EnvironmentID: envID, Hostname: "new-1", Version: "1.0.0"}); err != nil {
		t.Fatalf("the new secret must work: %v", err)
	}
	read, err := store.GetApplication(ctx, app.ID)
	if err != nil || read.SecretVersion != 2 || read.SecretPreview != rotated.Preview || read.Secret != "" {
		t.Fatalf("a read shows the new version and preview, never the secret, got %#v (%v)", read, err)
	}

	for _, stale := range []int{1, 3} {
		_, err = store.RotateApplicationSecret(ctx, actorID, app.ID, stale)
		requireConflict(t, "stale rotation", err, control.ErrSecretVersionStale)
	}
	if _, err := store.RotateApplicationSecret(ctx, actorID, "app_missing", 1); !errors.Is(err, control.ErrNotFound) {
		t.Fatalf("unknown application: expected ErrNotFound, got %v", err)
	}

	const racers = 8
	results := make(chan error, racers)
	var wg sync.WaitGroup
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.RotateApplicationSecret(ctx, actorID, app.ID, 2)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	won := 0
	for err := range results {
		switch {
		case err == nil:
			won++
		case errors.Is(err, control.ErrConflict):
			requireConflict(t, "losing rotation", err, control.ErrSecretVersionStale)
		default:
			t.Fatalf("unexpected rotation error %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("exactly one of %d rotations on the same version must win, %d did", racers, won)
	}
	if read, _ := store.GetApplication(ctx, app.ID); read.SecretVersion != 3 {
		t.Fatalf("the version must advance once, got %d", read.SecretVersion)
	}
}

// DeletedApplicationIsGone checks that nothing serves a deleted application's
// environments, agents or settings and that every write aimed at them is not
// found, while its name is free for a new application that starts empty.
func DeletedApplicationIsGone(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	name := "Gone " + control.NewID("app")
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: name, Environments: []control.Environment{{Name: "production", Kind: "production"}}})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	env := app.Environments[0]
	agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "gone-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if _, err := store.ListApplicationSettings(ctx, app.ID, env.ID); err != nil {
		t.Fatalf("settings of a live application: %v", err)
	}
	if err := store.DeleteApplication(ctx, actorID, app.ID); err != nil {
		t.Fatalf("delete application: %v", err)
	}

	if _, ok := listedApplication(t, store, nil, app.ID); ok {
		t.Fatal("a deleted application was listed")
	}
	notFound := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, control.ErrNotFound) {
			t.Fatalf("%s: expected ErrNotFound, got %v", what, err)
		}
	}
	_, err = store.GetApplication(ctx, app.ID)
	notFound("get application", err)
	label := "x"
	_, err = store.UpdateApplication(ctx, actorID, app.ID, control.ApplicationPatch{Description: &label})
	notFound("update application", err)
	_, err = store.RotateApplicationSecret(ctx, actorID, app.ID, 1)
	notFound("rotate secret", err)
	notFound("delete application again", store.DeleteApplication(ctx, actorID, app.ID))
	_, err = store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "late", Kind: "test"})
	notFound("create environment", err)
	_, err = store.UpdateEnvironment(ctx, actorID, app.ID, env.ID, control.EnvironmentPatch{Name: &label})
	notFound("update environment", err)
	notFound("delete environment", store.DeleteEnvironment(ctx, actorID, app.ID, env.ID))
	_, err = store.ListApplicationSettings(ctx, app.ID, "")
	notFound("application settings", err)
	_, err = store.ListApplicationSettings(ctx, app.ID, env.ID)
	notFound("environment settings", err)
	_, err = store.ResolveApplicationConfig(ctx, app.ID, env.ID)
	notFound("resolved config", err)
	_, err = store.UpdateAgentAlias(ctx, actorID, agent.ID, "alias")
	notFound("agent alias", err)
	_, err = store.SetAgentIgnored(ctx, actorID, agent.ID, true)
	notFound("agent ignore", err)
	_, err = store.DeleteAgents(ctx, actorID, []string{agent.ID})
	notFound("agent delete", err)
	if _, err := store.HeartbeatAgent(ctx, agent.ID, "online"); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("heartbeat of a deleted application's agent: expected ErrAgentNotFound, got %v", err)
	}
	if _, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "late-1", Version: "1.0.0"}); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("registering into a deleted application: expected ErrUnauthorized, got %v", err)
	}
	if err := store.AuthorizeAgent(ctx, app.ID, app.Secret, env.ID, agent.ID); !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("a deleted application's agent: expected ErrUnauthorized, got %v", err)
	}
	for _, kind := range []control.ResourceKind{control.ResourceEnvironment, control.ResourceAgent} {
		owners, err := store.ResourceOwners(ctx, kind, []string{env.ID, agent.ID})
		if err != nil || len(owners) != 0 {
			t.Fatalf("%s owners of a deleted application: %v (%v)", kind, owners, err)
		}
	}
	for _, query := range []control.AgentQuery{{}, {ApplicationID: app.ID}, {EnvironmentID: env.ID}, {Scope: tenancy.Scope{app.ID}}} {
		agents, err := store.ListAgents(ctx, query)
		if err != nil {
			t.Fatalf("list agents: %v", err)
		}
		for _, listed := range agents {
			if listed.ID == agent.ID {
				t.Fatalf("a deleted application's agent was listed for %#v", query)
			}
		}
	}

	reborn, err := store.CreateApplication(ctx, actorID, control.Application{Name: name})
	if err != nil {
		t.Fatalf("a deleted application's name must be reusable: %v", err)
	}
	read, err := store.GetApplication(ctx, reborn.ID)
	if err != nil || len(read.Environments) != 0 || read.Fleet.Total != 0 {
		t.Fatalf("a new application must not inherit its predecessor's environments or agents, got %#v (%v)", read, err)
	}
}

// RegistrationRacesEnvironmentDeletion checks that registrations and the
// deletion of their environment each end cleanly: a registration succeeds or
// finds the environment gone, a deletion succeeds or is refused for agents,
// and no agent is left in an environment that was deleted.
func RegistrationRacesEnvironmentDeletion(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Race " + control.NewID("app")})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	for round := range 8 {
		env, err := store.CreateEnvironment(ctx, actorID, app.ID, control.Environment{Name: "race", Kind: "test"})
		if err != nil {
			t.Fatalf("round %d: create environment: %v", round, err)
		}
		errs := make(chan error, 4)
		var wg sync.WaitGroup
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "racer", Version: "1.0.0"})
				if err != nil && !errors.Is(err, control.ErrNotFound) {
					errs <- err
				}
			}()
		}
		var deleteErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			deleteErr = store.DeleteEnvironment(ctx, actorID, app.ID, env.ID)
		}()
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("round %d: a registration must succeed or find the environment gone, got %v", round, err)
		}
		agents, err := store.ListAgents(ctx, control.AgentQuery{EnvironmentID: env.ID})
		if err != nil {
			t.Fatalf("round %d: list agents: %v", round, err)
		}
		switch {
		case deleteErr == nil:
			if len(agents) != 0 {
				t.Fatalf("round %d: %d agents remain in a deleted environment", round, len(agents))
			}
		case errors.Is(deleteErr, control.ErrConflict):
			if len(agents) == 0 {
				t.Fatalf("round %d: the deletion was refused for agents but none are registered", round)
			}
			ids := make([]string, 0, len(agents))
			for _, agent := range agents {
				ids = append(ids, agent.ID)
			}
			if _, err := store.DeleteAgents(ctx, actorID, ids); err != nil {
				t.Fatalf("round %d: clear agents: %v", round, err)
			}
			if err := store.DeleteEnvironment(ctx, actorID, app.ID, env.ID); err != nil {
				t.Fatalf("round %d: delete the emptied environment: %v", round, err)
			}
		default:
			t.Fatalf("round %d: unexpected deletion error %v", round, deleteErr)
		}
	}
}

// AgentRegistrationDefaults checks that a registration without a runtime
// stores the default one.
func AgentRegistrationDefaults(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(ctx, actorID, control.Application{Name: "Defaults " + control.NewID("app"), Environments: []control.Environment{{Name: "production", Kind: "production"}}})
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	registered, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: app.Environments[0].ID, Hostname: "defaults-1", Version: "1.0.0"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if registered.Runtime != "java" || registered.Status != "online" {
		t.Fatalf("expected the java runtime and an online status, got %#v", registered)
	}
	agents, err := store.ListAgents(ctx, control.AgentQuery{ApplicationID: app.ID})
	if err != nil || len(agents) != 1 || agents[0].Runtime != "java" {
		t.Fatalf("the stored agent must carry the default runtime, got %#v (%v)", agents, err)
	}
}
