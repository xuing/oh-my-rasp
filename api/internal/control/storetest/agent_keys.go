package storetest

import (
	"slices"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// AgentSearchAndOrderFollowGo checks that searching and ordering agents fold
// case by Go's Unicode rules and compare bytes, whatever the database's
// locale: dotted and dotless capitals, Greek, LIKE's own metacharacters and
// padding search as Go says, and non-ASCII display names page in byte order.
func AgentSearchAndOrderFollowGo(t *testing.T, store control.Store, actorID string) {
	f := newFleet(t, store, actorID)
	ctx := t.Context()
	app, env := f.application("Search")
	ids := map[string]string{}
	for _, hostname := range []string{"İSTANBUL-1", "INSTANCE-2", "web_1", "web-1", "cache-3", "ΣΙΣΥΦΟΣ-4"} {
		ids[hostname] = f.agent(app, env, hostname).ID
	}
	alias := "100% Cache"
	if _, err := store.UpdateAgent(ctx, actorID, ids["cache-3"], control.AgentPatch{Alias: &alias}); err != nil {
		t.Fatalf("alias: %v", err)
	}
	for search, want := range map[string][]string{
		"istanbul":    {"İSTANBUL-1"},
		" Instance ":  {"INSTANCE-2"},
		"b_1":         {"web_1"},
		"%":           {"cache-3"},
		"0% c":        {"cache-3"},
		"σισυφοσ":     {"ΣΙΣΥΦΟΣ-4"},
		"WEB":         {"web-1", "web_1"},
		"no such one": {},
	} {
		page, err := store.ListAgents(ctx, control.AgentQuery{ApplicationID: app.ID, Search: search})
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
		if _, err := store.UpdateAgent(ctx, actorID, agent.ID, control.AgentPatch{Alias: &name}); err != nil {
			t.Fatalf("alias %s: %v", name, err)
		}
	}
	var got []string
	for offset := 0; offset < 9; offset += 3 {
		page, err := store.ListAgents(ctx, control.AgentQuery{ApplicationID: ordered.ID, Limit: 3, Offset: offset})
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

// VersionStatusesFollowPrecedence checks each version case on the store's
// views and its version status filter, and on control.AgentVersionStatus.
func VersionStatusesFollowPrecedence(t *testing.T, store control.Store, actorID string) {
	f := newFleet(t, store, actorID)
	ctx := t.Context()
	const minimum = "2.0.0-beta.2"
	if _, err := store.UpsertSystemSetting(ctx, actorID, control.SystemSetting{Key: control.AgentMinimumVersionKey, Value: map[string]any{"version": minimum}}); err != nil {
		t.Fatalf("minimum version: %v", err)
	}
	app, env := f.application("Versions")
	counts := map[string]int{}
	for version, want := range versionCases {
		if got := control.AgentVersionStatus(version, minimum); got != want {
			t.Fatalf("Go: %s against %s is %s, want %s", version, minimum, got, want)
		}
		agent, err := store.RegisterAgent(ctx, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: "v-" + version, Version: version})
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
		page, err := store.ListAgents(ctx, control.AgentQuery{ApplicationID: app.ID, VersionStatuses: []string{status}, Limit: 1})
		if err != nil || page.Total != want || len(page.Items) != 1 || page.Items[0].VersionStatus != status {
			t.Fatalf("filter %s: total %d, want %d (%v)", status, page.Total, want, err)
		}
	}
}
