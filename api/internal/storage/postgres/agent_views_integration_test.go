package postgres

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// agentSearchAndOrderFollowGo checks that searching and ordering agents fold
// case by Go's Unicode rules and compare bytes, whatever the database's
// locale: dotted and dotless capitals, Greek, LIKE's own metacharacters and
// padding search as Go says, and non-ASCII display names page in byte order.
func agentSearchAndOrderFollowGo(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Search")
	ids := map[string]string{}
	for _, hostname := range []string{"İSTANBUL-1", "INSTANCE-2", "web_1", "web-1", "cache-3", "ΣΙΣΥΦΟΣ-4"} {
		ids[hostname] = f.agent(app, env, hostname).ID
	}
	alias := "100% Cache"
	if _, err := store.UpdateAgent(admin.In(ctx), ids["cache-3"], control.AgentPatch{ExpectedRevision: viewAgent(t, store, ids["cache-3"]).Revision, Alias: &alias}); err != nil {
		t.Fatalf("alias: %v", err)
	}
	for search, want := range map[string][]string{
		"istanbul":    {"İSTANBUL-1"},
		" Instance ":  {"INSTANCE-2"},
		"b_1":         {"web_1"},
		"%":           {"cache-3"},
		"0% c":        {"cache-3"},
		"σισυφοσ":     {"ΣΙΣΥΦΟΣ-4"},
		"σισυφος":     {"ΣΙΣΥΦΟΣ-4"},
		"WEB":         {"web-1", "web_1"},
		"no such one": {},
	} {
		page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID, Search: search})
		if err != nil {
			t.Fatalf("search %q: %v", search, err)
		}
		got := []string{}
		for _, view := range page.Items {
			got = append(got, view.Hostname)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || page.Total != len(want) {
			t.Fatalf("search %q: %v (total %d), want %v", search, got, page.Total, want)
		}
	}

	ordered, env := f.application("Order")
	for _, name := range []string{"Zeta", "alpha", "Ärzte", "Éclair", "beta", "Iris", "jade"} {
		agent := f.agent(ordered, env, "host-"+strings.ToLower(name))
		if _, err := store.UpdateAgent(admin.In(ctx), agent.ID, control.AgentPatch{ExpectedRevision: agent.Revision, Alias: &name}); err != nil {
			t.Fatalf("alias %s: %v", name, err)
		}
	}
	var got []string
	for offset := 0; offset < 9; offset += 3 {
		page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: ordered.ID, Limit: 3, Offset: offset})
		if err != nil || page.Total != 7 {
			t.Fatalf("page at %d: total %d, %v", offset, page.Total, err)
		}
		for _, view := range page.Items {
			got = append(got, view.DisplayName())
		}
	}
	if want := []string{"alpha", "beta", "Iris", "jade", "Zeta", "Ärzte", "Éclair"}; !slices.Equal(got, want) {
		t.Fatalf("pages order %v, want %v", got, want)
	}
}

// versionCases are agent versions and their status against the minimum
// 2.0.0-beta.2, in semver precedence, which Go and the database must both
// decide.
var versionCases = map[string]string{
	"1.99.99":                   control.VersionOutdated,
	"2.0.0-2":                   control.VersionOutdated,
	"2.0.0-Beta.2":              control.VersionOutdated,
	"2.0.0-alpha":               control.VersionOutdated,
	"2.0.0-alpha.1":             control.VersionOutdated,
	"2.0.0-beta":                control.VersionOutdated,
	"2.0.0-beta.1":              control.VersionOutdated,
	"2.0.0-beta.2":              control.VersionCurrent,
	"2.0.0-beta.2+build.9":      control.VersionCurrent,
	"2.0.0-beta.2.0":            control.VersionCurrent,
	"2.0.0-beta.10":             control.VersionCurrent,
	"2.0.0-beta.11":             control.VersionCurrent,
	"2.0.0-betb":                control.VersionCurrent,
	"2.0.0-rc.1":                control.VersionCurrent,
	"2.0.0":                     control.VersionCurrent,
	"10.0.0":                    control.VersionCurrent,
	"99999999999999999999.0.0":  control.VersionCurrent,
	"v2.0.0":                    control.VersionUnknown,
	"2.0":                       control.VersionUnknown,
	"02.0.0":                    control.VersionUnknown,
	"2.0.0-01":                  control.VersionUnknown,
	"nightly":                   control.VersionUnknown,
	"2.0.0-beta.2+build.9.SNAP": control.VersionCurrent,
}

// versionStatusesFollowPrecedence checks each version case on the store's
// views and its version status filter, and on control.AgentVersionStatus.
func versionStatusesFollowPrecedence(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	const minimum = "2.0.0-beta.2"
	setMinimumAgentVersion(t, store, admin, minimum)
	app, env := f.application("Versions")
	counts := map[string]int{}
	for version, want := range versionCases {
		if got := control.AgentVersionStatus(version, minimum); got != want {
			t.Fatalf("Go: %s against %s is %s, want %s", version, minimum, got, want)
		}
		agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "v-" + version, Version: version})
		if err != nil {
			t.Fatalf("register %s: %v", version, err)
		}
		view, err := store.GetAgent(ctx, agent.ID)
		if err != nil || view.VersionStatus != want {
			t.Fatalf("store: %s against %s is %q, want %s (%v)", version, minimum, view.VersionStatus, want, err)
		}
		counts[want]++
	}
	for status, want := range counts {
		page, err := store.ListAgents(ctx, control.AgentQuery{Scope: tenancy.All(), ApplicationID: app.ID, VersionStatuses: []string{status}, Limit: 1})
		if err != nil || page.Total != want || len(page.Items) != 1 || page.Items[0].VersionStatus != status {
			t.Fatalf("filter %s: total %d, want %d (%v)", status, page.Total, want, err)
		}
	}
}

// agentStatusGroupsCountTheViews checks that the groups a metrics scrape
// reads count the agents as the store's own views classify them, ignored
// agents included, and only those of applications the scope allows.
func agentStatusGroupsCountTheViews(t *testing.T, store control.Store, admin storetest.Actor) {
	f := newFleet(t, store, admin)
	ctx := t.Context()
	app, env := f.application("Grouped")
	staging := f.environment(app, "staging")
	other, otherEnv := f.application("Other")
	reports := []string{"", " ONLINE ", "Degraded", "\vOFFLINE\v", "\tdisabled\f", "degraded"}
	reporting := storetest.AsAgentOf(t, store, app)
	for i, report := range reports {
		agent := f.agent(app, []control.Environment{env, staging}[i%2], "grouped-"+strconv.Itoa(i))
		if _, err := store.HeartbeatAgent(reporting, agent.ID, report); err != nil {
			t.Fatalf("heartbeat %q: %v", report, err)
		}
		if i == 2 {
			yes := true
			if _, err := store.UpdateAgent(admin.In(ctx), agent.ID, control.AgentPatch{ExpectedRevision: agent.Revision, Ignored: &yes}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.agent(other, otherEnv, "elsewhere")

	for _, scope := range []tenancy.Scope{tenancy.All(), tenancy.Only(app.ID)} {
		page, err := store.ListAgents(ctx, control.AgentQuery{Scope: scope, IncludeIgnored: true})
		if err != nil {
			t.Fatal(err)
		}
		want := map[[3]string]control.AgentStatusGroup{}
		for _, view := range page.Items {
			key := [3]string{view.ApplicationID, view.EnvironmentID, control.AgentStatus(view.Status, view.Connectivity)}
			group := want[key]
			group.ApplicationID, group.EnvironmentID, group.Status = key[0], key[1], key[2]
			group.Agents++
			if view.LastSeenAt.After(group.LastSeenAt) {
				group.LastSeenAt = view.LastSeenAt
			}
			want[key] = group
		}
		groups, err := store.AgentStatusGroups(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		got := map[[3]string]control.AgentStatusGroup{}
		for _, group := range groups {
			got[[3]string{group.ApplicationID, group.EnvironmentID, group.Status}] = group
		}
		if len(got) != len(want) || len(groups) != len(want) {
			t.Fatalf("scope %v: groups %+v, views say %+v", scope, groups, want)
		}
		for key, group := range want {
			if g := got[key]; g.Agents != group.Agents || !g.LastSeenAt.Equal(group.LastSeenAt) {
				t.Fatalf("scope %v: group %v is %+v, views say %+v", scope, key, g, group)
			}
		}
		if !scope.IsAll() && len(want) != len(reports) {
			t.Fatalf("scope %v: %d groups, want %d (%v)", scope, len(want), len(reports), want)
		}
	}
}
