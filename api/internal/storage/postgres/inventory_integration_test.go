package postgres

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Agents of different environments report the same package at once, some of
// them twice: the package ends as one row per environment, never a duplicate
// and never a lost row.
func TestConcurrentDependencyReportsKeepOneRowPerEnvironment(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := t.Context()
	app, err := store.CreateApplication(admin.In(ctx), control.Application{Name: "Concurrent " + control.NewID("app")})
	if err != nil {
		t.Fatal(err)
	}
	var agents []control.Agent
	for _, name := range []string{"production", "staging", "canary"} {
		env, err := store.CreateEnvironment(admin.In(ctx), app.ID, control.Environment{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		agent, err := storetest.RegisterAgent(ctx, store, app.ID, app.Secret, control.Agent{EnvironmentID: env.ID, Hostname: name + "-1", Version: "1"})
		if err != nil {
			t.Fatal(err)
		}
		agents = append(agents, agent)
	}
	reporting := storetest.AsAgentOf(t, store, app)
	// An unattributed legacy-style row waits to be claimed while they race.
	if _, err := store.IngestDependency(reporting, control.Dependency{ApplicationID: app.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agent := agents[i%len(agents)]
			if _, err := store.IngestDependency(reporting, control.Dependency{ApplicationID: app.ID, AgentID: agent.ID, Name: "lib", Version: "1", Ecosystem: "maven"}); err != nil {
				t.Errorf("ingest: %v", err)
			}
		}()
	}
	wg.Wait()
	page, err := store.ListDependencies(admin.In(ctx), control.DependencyQuery{ApplicationID: app.ID})
	if err != nil || page.Total != len(agents) {
		t.Fatalf("expected one row per environment, got %#v (%v)", page, err)
	}
	seen := map[string]bool{}
	for _, dep := range page.Items {
		if dep.EnvironmentID == "" || seen[dep.EnvironmentID] {
			t.Fatalf("every row has its own environment: %#v", page.Items)
		}
		seen[dep.EnvironmentID] = true
	}
}

type inventoryFixture struct {
	app          control.Application
	prod, stage  control.Environment
	prodAgent    control.Agent
	stageAgent   control.Agent
	foreignAgent control.Agent
	// reporting is a request of an agent of app.
	reporting context.Context
}

func newInventoryFixture(t *testing.T, store control.Store, admin storetest.Actor) inventoryFixture {
	t.Helper()
	ctx := t.Context()
	var f inventoryFixture
	var err error
	if f.app, err = store.CreateApplication(admin.In(ctx), control.Application{Name: "Inventory " + control.NewID("app")}); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if f.prod, err = store.CreateEnvironment(admin.In(ctx), f.app.ID, control.Environment{Name: "production"}); err != nil {
		t.Fatalf("create production: %v", err)
	}
	if f.stage, err = store.CreateEnvironment(admin.In(ctx), f.app.ID, control.Environment{Name: "staging"}); err != nil {
		t.Fatalf("create staging: %v", err)
	}
	f.reporting = storetest.AsAgentOf(t, store, f.app)
	register := func(envID, hostname string) control.Agent {
		agent, err := store.RegisterAgent(f.reporting, control.Agent{EnvironmentID: envID, Hostname: hostname, Version: "1.0.0", Runtime: "java"})
		if err != nil {
			t.Fatalf("register %s: %v", hostname, err)
		}
		return agent
	}
	f.prodAgent = register(f.prod.ID, "prod-1")
	f.stageAgent = register(f.stage.ID, "stage-1")
	return f
}

func (f inventoryFixture) ingestDependency(t *testing.T, store control.Store, dep control.Dependency) control.Dependency {
	t.Helper()
	stored, err := store.IngestDependency(f.reporting, dep)
	if err != nil {
		t.Fatalf("ingest %s: %v", dep.Name, err)
	}
	return stored
}

func dependencyNames(page control.DependencyPage) []string {
	names := make([]string, 0, len(page.Items))
	for _, dep := range page.Items {
		names = append(names, dep.Name)
	}
	return names
}

func listDependencies(t *testing.T, store control.Store, query control.DependencyQuery) control.DependencyPage {
	t.Helper()
	page, err := store.ListDependencies(tenancy.WithScope(t.Context(), tenancy.All()), query)
	if err != nil {
		t.Fatalf("list dependencies %+v: %v", query, err)
	}
	return page
}

func requireNames(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s: expected %v, got %v", what, want, got)
	}
}

func requireValidation(t *testing.T, what string, err error, path string, code string) {
	t.Helper()
	var validation control.ValidationError
	if !errors.As(err, &validation) || len(validation.Fields) != 1 || validation.Fields[0].Path != path || validation.Fields[0].Code != code {
		t.Fatalf("%s: expected a %s error on %s, got %v", what, code, path, err)
	}
}

// TestPostgresStoreDependencyInventory checks the dependency grain
// (application, environment, package, version, ecosystem), the severity order
// of vulnerabilities, the shared filter set of list, summary and stream, the
// list order and its paging.
func TestPostgresStoreDependencyInventory(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := admin.In(t.Context())
	f := newInventoryFixture(t, store, admin)
	at := time.Now().UTC().Truncate(time.Second)
	in := func(agent control.Agent, name string, vulnerabilities ...control.DependencyVulnerability) control.Dependency {
		return f.ingestDependency(t, store, control.Dependency{
			ApplicationID: f.app.ID, AgentID: agent.ID, Name: name, Version: "1.0.0", Ecosystem: "Maven",
			Licenses: []string{"Apache-2.0"}, Vulnerabilities: vulnerabilities, ObservedAt: at,
		})
	}

	// A critical known-exploited vulnerability reported behind a low one
	// still decides the dependency's rank (ledger F106).
	log4j := in(f.prodAgent, "log4j-core",
		control.DependencyVulnerability{ID: "CVE-LOW", Severity: "low", CVSS: 3.1},
		control.DependencyVulnerability{ID: "CVE-KEV", Severity: "Critical", CVSS: 9.8, KnownExploited: true},
		control.DependencyVulnerability{ID: "CVE-HIGH", Severity: "high", CVSS: 8.1},
		control.DependencyVulnerability{ID: "CVE-HIGH-B", Severity: "high", CVSS: 8.1},
	)
	if log4j.MaxSeverity != "critical" || !log4j.KnownExploited || log4j.EnvironmentID != f.prod.ID || log4j.Ecosystem != "maven" {
		t.Fatalf("ingest result: %#v", log4j)
	}
	in(f.prodAgent, "spring-web", control.DependencyVulnerability{ID: "CVE-H", Severity: "high", CVSS: 7.5})
	in(f.prodAgent, "jackson", control.DependencyVulnerability{ID: "CVE-H2", Severity: "high", CVSS: 8.8})
	in(f.prodAgent, "mystery", control.DependencyVulnerability{ID: "GHSA-1", Severity: "bogus"})
	in(f.prodAgent, "zlib")
	in(f.prodAgent, "aardvark")

	all := control.DependencyQuery{ApplicationID: f.app.ID}
	page := listDependencies(t, store, all)
	requireNames(t, "list order: severity, then CVSS, then name", dependencyNames(page), "log4j-core", "jackson", "spring-web", "mystery", "aardvark", "zlib")
	if page.Total != 6 {
		t.Fatalf("total: %d", page.Total)
	}
	got := page.Items[0]
	ids := []string{}
	for _, vulnerability := range got.Vulnerabilities {
		ids = append(ids, vulnerability.ID)
	}
	requireNames(t, "vulnerability order: severity, CVSS, id", ids, "CVE-KEV", "CVE-HIGH", "CVE-HIGH-B", "CVE-LOW")
	if got.MaxSeverity != "critical" || !got.KnownExploited || got.Vulnerabilities[0].Severity != "critical" {
		t.Fatalf("computed risk: %#v", got)
	}
	if page.Items[3].MaxSeverity != "unknown" || page.Items[4].MaxSeverity != "" {
		t.Fatalf("unknown and absent severity: %#v %#v", page.Items[3], page.Items[4])
	}

	// Paging reports the total of the whole filter set.
	second := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, Limit: 2, Offset: 2})
	requireNames(t, "second page", dependencyNames(second), "spring-web", "mystery")
	if second.Total != 6 {
		t.Fatalf("paged total: %d", second.Total)
	}
	past := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, Limit: 2, Offset: 40})
	if len(past.Items) != 0 || past.Total != 6 {
		t.Fatalf("past the end: %#v", past)
	}

	// The same package in another environment is another row; reporting it
	// again from the first environment updates its row and keeps its id.
	stagingLog4j := in(f.stageAgent, "log4j-core", control.DependencyVulnerability{ID: "CVE-LOW", Severity: "low"})
	if stagingLog4j.ID == log4j.ID || stagingLog4j.EnvironmentID != f.stage.ID {
		t.Fatalf("staging row: %#v", stagingLog4j)
	}
	again := in(f.prodAgent, "log4j-core", control.DependencyVulnerability{ID: "CVE-KEV", Severity: "critical", CVSS: 9.8, KnownExploited: true})
	if again.ID != log4j.ID {
		t.Fatalf("re-observation changed the id: %s -> %s", log4j.ID, again.ID)
	}
	if total := listDependencies(t, store, all).Total; total != 7 {
		t.Fatalf("one row per package and environment: expected 7, got %d", total)
	}
	prodOnly := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, EnvironmentID: f.prod.ID})
	if prodOnly.Total != 6 || len(prodOnly.Items[0].Vulnerabilities) != 1 {
		t.Fatalf("re-observation replaces the vulnerabilities: %#v", prodOnly.Items[0])
	}
	stageOnly := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, EnvironmentID: f.stage.ID})
	requireNames(t, "environment filter", dependencyNames(stageOnly), "log4j-core")

	// A report no agent stands behind has no environment; the first
	// environment to report the package later takes the row over.
	unattributed := f.ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, Name: "orphan-lib", Version: "2.0", Ecosystem: "npm", ObservedAt: at})
	if unattributed.EnvironmentID != "" {
		t.Fatalf("an unattributed report has no environment: %#v", unattributed)
	}
	if hidden := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, Q: "orphan"}); hidden.Total != 0 {
		t.Fatalf("an unknown environment matches no environment filter: %#v", hidden)
	}
	claimed := f.ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, AgentID: f.stageAgent.ID, Name: "orphan-lib", Version: "2.0", Ecosystem: "npm", ObservedAt: at.Add(time.Second)})
	if claimed.ID != unattributed.ID || claimed.EnvironmentID != f.stage.ID {
		t.Fatalf("expected the unknown row to be claimed by staging: %#v then %#v", unattributed, claimed)
	}
	if listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, Q: "orphan"}).Total != 1 {
		t.Fatal("claiming must not leave a second row")
	}

	// One filter set serves list, summary and stream.
	yes, no := true, false
	filters := []struct {
		name  string
		query control.DependencyQuery
		want  []string
	}{
		{"name, ignoring case", control.DependencyQuery{Q: "SPRING"}, []string{"spring-web"}},
		{"ecosystem", control.DependencyQuery{Ecosystem: "npm"}, []string{"orphan-lib"}},
		{"minimum severity high", control.DependencyQuery{MinSeverity: "high"}, []string{"log4j-core", "jackson", "spring-web"}},
		{"minimum severity low leaves out unknown", control.DependencyQuery{MinSeverity: "low"}, []string{"log4j-core", "jackson", "spring-web", "log4j-core"}},
		{"vulnerable", control.DependencyQuery{Vulnerable: &yes, EnvironmentID: f.prod.ID}, []string{"log4j-core", "jackson", "spring-web", "mystery"}},
		{"not vulnerable", control.DependencyQuery{Vulnerable: &no, EnvironmentID: f.prod.ID}, []string{"aardvark", "zlib"}},
		{"known exploited", control.DependencyQuery{KnownExploited: &yes}, []string{"log4j-core"}},
		{"not known exploited", control.DependencyQuery{KnownExploited: &no, EnvironmentID: f.prod.ID}, []string{"jackson", "spring-web", "mystery", "aardvark", "zlib"}},
	}
	for _, c := range filters {
		query := c.query
		query.ApplicationID = f.app.ID
		listed := dependencyNames(listDependencies(t, store, query))
		requireNames(t, "list "+c.name, listed, c.want...)
		summary, err := store.DependencySummary(ctx, query)
		if err != nil {
			t.Fatalf("summary %s: %v", c.name, err)
		}
		streamed := []string{}
		if err := store.StreamDependencies(ctx, query, func(dep control.Dependency) error {
			streamed = append(streamed, dep.Name)
			return nil
		}); err != nil {
			t.Fatalf("stream %s: %v", c.name, err)
		}
		if summary.DependencyCount != len(streamed) {
			t.Fatalf("%s: summary counts %d, stream yields %d", c.name, summary.DependencyCount, len(streamed))
		}
		requireNames(t, "stream "+c.name, streamed, c.want...)
	}

	summary, err := store.DependencySummary(ctx, control.DependencyQuery{ApplicationID: f.app.ID, EnvironmentID: f.prod.ID})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if summary.DependencyCount != 6 || summary.VulnerableCount != 4 || summary.KnownExploitedCount != 1 ||
		summary.BySeverity["critical"] != 1 || summary.BySeverity["high"] != 2 || summary.BySeverity["medium"] != 0 || summary.BySeverity["low"] != 0 || summary.BySeverity["unknown"] != 1 {
		t.Fatalf("summary: %#v", summary)
	}
	if len(summary.ByEcosystem) != 1 || summary.ByEcosystem[0] != (control.DependencyEcosystemCount{Ecosystem: "maven", Count: 6}) {
		t.Fatalf("ecosystems: %#v", summary.ByEcosystem)
	}
	whole, err := store.DependencySummary(ctx, control.DependencyQuery{ApplicationID: f.app.ID})
	if err != nil || len(whole.ByEcosystem) != 2 || whole.ByEcosystem[0].Ecosystem != "maven" || whole.ByEcosystem[0].Count != 7 || whole.ByEcosystem[1].Ecosystem != "npm" {
		t.Fatalf("ecosystems by count: %#v (%v)", whole.ByEcosystem, err)
	}

	// Each caller sees only its applications.
	for name, scope := range map[string]tenancy.Scope{"another application": tenancy.Only("app_other"), "none": tenancy.Only()} {
		scoped := tenancy.WithScope(ctx, scope)
		page, err := store.ListDependencies(scoped, control.DependencyQuery{})
		if err != nil || len(page.Items) != 0 || page.Total != 0 {
			t.Fatalf("%s: list %#v (%v)", name, page, err)
		}
		if summary, err := store.DependencySummary(scoped, control.DependencyQuery{}); err != nil || summary.DependencyCount != 0 {
			t.Fatalf("%s: summary %#v (%v)", name, summary, err)
		}
		if err := store.StreamDependencies(scoped, control.DependencyQuery{}, func(control.Dependency) error { return errors.New("visited") }); err != nil {
			t.Fatalf("%s: stream: %v", name, err)
		}
	}
	own := tenancy.WithScope(ctx, tenancy.Only(f.app.ID))
	if page, err := store.ListDependencies(own, control.DependencyQuery{}); err != nil || page.Total != 8 {
		t.Fatalf("own scope: %#v (%v)", page, err)
	}

	// A visitor error stops the stream and comes back unchanged.
	stop := errors.New("stop")
	visited := 0
	if err := store.StreamDependencies(ctx, all, func(control.Dependency) error { visited++; return stop }); !errors.Is(err, stop) || visited != 1 {
		t.Fatalf("stream stop: visited %d, err %v", visited, err)
	}

	// Filters the contract forbids are validation errors naming the member.
	for _, c := range []struct {
		query control.DependencyQuery
		path  string
		code  string
	}{
		{control.DependencyQuery{MinSeverity: "info"}, "/min_severity", control.FieldInvalidFormat},
		{control.DependencyQuery{Limit: 501}, "/limit", control.FieldOutOfRange},
		{control.DependencyQuery{Offset: -1}, "/offset", control.FieldOutOfRange},
		{control.DependencyQuery{Q: string(repeatRune('x', 201))}, "/q", control.FieldTooLong},
		{control.DependencyQuery{Ecosystem: string(repeatRune('x', 51))}, "/ecosystem", control.FieldTooLong},
	} {
		_, err := store.ListDependencies(ctx, c.query)
		requireValidation(t, "list "+c.path, err, c.path, c.code)
		_, err = store.DependencySummary(ctx, c.query)
		requireValidation(t, "summary "+c.path, err, c.path, c.code)
		err = store.StreamDependencies(ctx, c.query, func(control.Dependency) error { return nil })
		requireValidation(t, "stream "+c.path, err, c.path, c.code)
	}
	if _, err := store.IngestDependency(f.reporting, control.Dependency{ApplicationID: f.app.ID, Name: "  "}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("a dependency needs a name: %v", err)
	}
}

func repeatRune(r rune, n int) []rune {
	runes := make([]rune, n)
	for i := range runes {
		runes[i] = r
	}
	return runes
}

// TestPostgresStoreBaselineFindings checks that re-reporting a finding keeps
// its row and id, the list order, the filters, the paging total and the
// reporting agent's display name.
func TestPostgresStoreBaselineFindings(t *testing.T) {
	store, admin := openSeededStore(t)
	ctx := admin.In(t.Context())
	f := newInventoryFixture(t, store, admin)
	if _, err := store.UpdateAgent(ctx, f.stageAgent.ID, control.AgentPatch{ExpectedRevision: f.stageAgent.Revision, Alias: new("payments canary")}); err != nil {
		t.Fatalf("alias: %v", err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	report := func(agent control.Agent, env control.Environment, check, resource, severity, status string) control.BaselineFinding {
		finding, err := store.IngestBaselineFinding(f.reporting, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: env.ID, AgentID: agent.ID, CheckID: check, Title: "Check " + check,
			Severity: severity, Status: status, Resource: resource, ObservedAt: at,
		})
		if err != nil {
			t.Fatalf("report %s: %v", check, err)
		}
		return finding
	}
	first := report(f.prodAgent, f.prod, "jvm.b", "/etc/a", "medium", "warning")
	report(f.prodAgent, f.prod, "jvm.a", "/etc/a", "medium", "warning")
	report(f.stageAgent, f.stage, "jvm.a", "/etc/a", "medium", "warning")
	report(f.prodAgent, f.prod, "jvm.z", "", "critical", "passed")
	report(f.prodAgent, f.prod, "jvm.y", "", "critical", "failed")
	report(f.prodAgent, f.prod, "jvm.x", "", "info", "failed")
	report(f.prodAgent, f.prod, "jvm.w", "", "medium", "failed")

	// Re-observation changes the row, never its id or its place in the list.
	again := report(f.prodAgent, f.prod, "jvm.b", "/etc/a", "medium", "passed")
	if again.ID != first.ID {
		t.Fatalf("re-reporting changed the id: %s -> %s", first.ID, again.ID)
	}

	list := func(query control.BaselineFindingQuery) control.BaselineFindingPage {
		query.ApplicationID = f.app.ID
		page, err := store.ListBaselineFindings(ctx, query)
		if err != nil {
			t.Fatalf("list %+v: %v", query, err)
		}
		return page
	}
	checkStatus := func(page control.BaselineFindingPage) []string {
		out := make([]string, 0, len(page.Items))
		for _, finding := range page.Items {
			out = append(out, finding.CheckID+"/"+finding.Status)
		}
		return out
	}
	all := list(control.BaselineFindingQuery{})
	if all.Total != 7 {
		t.Fatalf("total: %d", all.Total)
	}
	requireNames(t, "order: severity, status, check, resource, agent", checkStatus(all),
		"jvm.y/failed", "jvm.z/passed", "jvm.w/failed", "jvm.a/warning", "jvm.a/warning", "jvm.b/passed", "jvm.x/failed")
	if all.Items[3].AgentID != min(f.prodAgent.ID, f.stageAgent.ID) {
		t.Fatalf("ties break on the agent: %#v", all.Items[3])
	}

	paged := list(control.BaselineFindingQuery{Limit: 2, Offset: 2})
	requireNames(t, "page", checkStatus(paged), "jvm.w/failed", "jvm.a/warning")
	if paged.Total != 7 {
		t.Fatalf("paged total: %d", paged.Total)
	}

	requireNames(t, "severity", checkStatus(list(control.BaselineFindingQuery{Severity: "critical"})), "jvm.y/failed", "jvm.z/passed")
	requireNames(t, "status", checkStatus(list(control.BaselineFindingQuery{Status: "failed"})), "jvm.y/failed", "jvm.w/failed", "jvm.x/failed")
	requireNames(t, "q on check id, ignoring case", checkStatus(list(control.BaselineFindingQuery{Q: "JVM.Z"})), "jvm.z/passed")
	requireNames(t, "q on resource", checkStatus(list(control.BaselineFindingQuery{Q: "etc/a", Severity: "medium", Status: "passed"})), "jvm.b/passed")
	requireNames(t, "q on title", checkStatus(list(control.BaselineFindingQuery{Q: "check jvm.x"})), "jvm.x/failed")
	if staging := list(control.BaselineFindingQuery{EnvironmentID: f.stage.ID}); staging.Total != 1 {
		t.Fatalf("environment filter: %#v", staging)
	}

	// The reporting agent is named the way people name it.
	for _, finding := range all.Items {
		want := f.prodAgent.Hostname
		if finding.AgentID == f.stageAgent.ID {
			want = "payments canary"
		}
		if finding.AgentDisplayName() != want || (finding.AgentHostname != f.prodAgent.Hostname && finding.AgentHostname != f.stageAgent.Hostname) {
			t.Fatalf("agent label of %#v: want display name %q", finding, want)
		}
	}

	scoped := tenancy.WithScope(ctx, tenancy.Only("app_other"))
	if page, err := store.ListBaselineFindings(scoped, control.BaselineFindingQuery{}); err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Fatalf("another application's findings are hidden: %#v (%v)", page, err)
	}
	for _, c := range []struct {
		query control.BaselineFindingQuery
		path  string
		code  string
	}{
		{control.BaselineFindingQuery{Severity: "bogus"}, "/severity", control.FieldInvalidFormat},
		{control.BaselineFindingQuery{Status: "bogus"}, "/status", control.FieldInvalidFormat},
		{control.BaselineFindingQuery{Limit: 501}, "/limit", control.FieldOutOfRange},
		{control.BaselineFindingQuery{Q: string(repeatRune('x', 201))}, "/q", control.FieldTooLong},
	} {
		_, err := store.ListBaselineFindings(ctx, c.query)
		requireValidation(t, "baseline "+c.path, err, c.path, c.code)
	}
	if _, err := store.IngestBaselineFinding(f.reporting, control.BaselineFinding{ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "x", Title: "x", Severity: "severe", Status: "failed"}); !errors.Is(err, control.ErrInvalid) {
		t.Fatalf("an unknown severity is invalid: %v", err)
	}
}
