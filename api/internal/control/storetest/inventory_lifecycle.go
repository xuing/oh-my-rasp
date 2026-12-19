package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func dependencyByName(t *testing.T, store control.Store, appID, name string) control.Dependency {
	t.Helper()
	page := listDependencies(t, store, control.DependencyQuery{ApplicationID: appID, Q: name})
	if page.Total != 1 {
		t.Fatalf("expected one dependency named %s, got %#v", name, page)
	}
	return page.Items[0]
}

func vulnerabilityIDs(dep control.Dependency) []string {
	ids := make([]string, 0, len(dep.Vulnerabilities))
	for _, vulnerability := range dep.Vulnerabilities {
		ids = append(ids, vulnerability.ID)
	}
	return ids
}

// DependencyObservationOrder checks that the newest observation of a package
// decides its stored state whatever order the reports arrive in: an older
// report changes nothing, and at the same instant the later arrival wins.
func DependencyObservationOrder(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	f := newInventoryFixture(t, store, actorID)
	noon := time.Now().UTC().Truncate(time.Second)
	report := func(name string, observed time.Time, path string, vulnerabilities ...control.DependencyVulnerability) control.Dependency {
		return ingestDependency(t, store, control.Dependency{
			ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: name, Version: "1", Ecosystem: "maven",
			PackagePath: path, Vulnerabilities: vulnerabilities, ObservedAt: observed,
		})
	}
	critical := control.DependencyVulnerability{ID: "CVE-CRIT", Severity: "critical", CVSS: 9.1}

	// The delayed clean report arrives after the newer critical one.
	report("late", noon.Add(10*time.Minute), "new.jar", critical)
	stale := report("late", noon, "old.jar")
	if stale.MaxSeverity != "critical" || !stale.ObservedAt.Equal(noon.Add(10*time.Minute)) || stale.PackagePath != "new.jar" {
		t.Fatalf("an overtaken report must answer with the stored state: %#v", stale)
	}
	kept := dependencyByName(t, store, f.app.ID, "late")
	if kept.MaxSeverity != "critical" || !kept.ObservedAt.Equal(noon.Add(10*time.Minute)) || kept.PackagePath != "new.jar" {
		t.Fatalf("a delayed report overwrote a newer one: %#v", kept)
	}
	summary, err := store.DependencySummary(t.Context(), control.DependencyQuery{ApplicationID: f.app.ID})
	if err != nil || summary.BySeverity["critical"] != 1 {
		t.Fatalf("the summary lost the critical count: %#v (%v)", summary, err)
	}

	// Reversed arrival order ends in the same state.
	report("reversed", noon, "old.jar")
	report("reversed", noon.Add(10*time.Minute), "new.jar", critical)
	if got := dependencyByName(t, store, f.app.ID, "reversed"); got.MaxSeverity != "critical" || got.PackagePath != "new.jar" {
		t.Fatalf("the newer report must win in either order: %#v", got)
	}

	// At the same instant the later arrival wins.
	report("tie", noon, "first.jar")
	report("tie", noon, "second.jar")
	if got := dependencyByName(t, store, f.app.ID, "tie"); got.PackagePath != "second.jar" {
		t.Fatalf("equal observation times: the later arrival must win: %#v", got)
	}

	// Reports racing with distinct times and payloads end with the newest.
	const reports = 16
	var wg sync.WaitGroup
	for _, i := range shuffled(reports) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.IngestDependency(t.Context(), control.Dependency{
				ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "race", Version: "1", Ecosystem: "maven",
				PackagePath: fmt.Sprintf("race-%02d.jar", i), ObservedAt: noon.Add(time.Duration(i) * time.Second),
				Vulnerabilities: []control.DependencyVulnerability{{ID: fmt.Sprintf("CVE-%02d", i), Severity: "high"}},
			})
			if err != nil {
				t.Errorf("report %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	got := dependencyByName(t, store, f.app.ID, "race")
	if got.PackagePath != "race-15.jar" || !slices.Equal(vulnerabilityIDs(got), []string{"CVE-15"}) || !got.ObservedAt.Equal(noon.Add(15*time.Second)) {
		t.Fatalf("the newest report must survive the race: %#v", got)
	}
}

// BaselineObservationOrder is DependencyObservationOrder for findings.
func BaselineObservationOrder(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	noon := time.Now().UTC().Truncate(time.Second)
	report := func(check string, observed time.Time, status, remediation string) control.BaselineFinding {
		finding, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: check, Title: "Check " + check,
			Severity: "high", Status: status, Resource: "r", Remediation: remediation, ObservedAt: observed,
		})
		if err != nil {
			t.Fatalf("report %s: %v", check, err)
		}
		return finding
	}
	stored := func(check string) control.BaselineFinding {
		page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID, Q: check})
		if err != nil || page.Total != 1 {
			t.Fatalf("finding %s: %#v (%v)", check, page, err)
		}
		return page.Items[0]
	}

	// A delayed passing report must not hide a newer failure.
	failed := report("late", noon.Add(10*time.Minute), "failed", "patch")
	answer := report("late", noon, "passed", "")
	if answer.ID != failed.ID || answer.Status != "failed" || !answer.ObservedAt.Equal(noon.Add(10*time.Minute)) {
		t.Fatalf("an overtaken report must answer with the stored state: %#v", answer)
	}
	if got := stored("late"); got.Status != "failed" || got.Remediation != "patch" || !got.ObservedAt.Equal(noon.Add(10*time.Minute)) {
		t.Fatalf("a delayed report overwrote a newer one: %#v", got)
	}

	report("reversed", noon, "passed", "")
	report("reversed", noon.Add(10*time.Minute), "failed", "patch")
	if got := stored("reversed"); got.Status != "failed" {
		t.Fatalf("the newer report must win in either order: %#v", got)
	}

	report("tie", noon, "failed", "first")
	report("tie", noon, "warning", "second")
	if got := stored("tie"); got.Status != "warning" || got.Remediation != "second" {
		t.Fatalf("equal observation times: the later arrival must win: %#v", got)
	}

	const reports = 16
	var wg sync.WaitGroup
	for _, i := range shuffled(reports) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
				ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "race", Title: "Check race",
				Severity: "high", Status: "failed", Resource: "r", Remediation: fmt.Sprintf("fix-%02d", i), ObservedAt: noon.Add(time.Duration(i) * time.Second),
			})
			if err != nil {
				t.Errorf("report %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if got := stored("race"); got.Remediation != "fix-15" || !got.ObservedAt.Equal(noon.Add(15*time.Second)) {
		t.Fatalf("the newest report must survive the race: %#v", got)
	}
}

// shuffled is 0..n-1 in an order that interleaves old and new.
func shuffled(n int) []int {
	order := make([]int, 0, n)
	for i := 0; i < n/2; i++ {
		order = append(order, n-1-i, i)
	}
	return order
}

// BaselineAgentNamesStayWithinTheirScope checks that a finding is labelled
// only by an agent of its own application and environment, even when the
// stored ids name an agent elsewhere.
func BaselineAgentNamesStayWithinTheirScope(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	other := newInventoryFixture(t, store, actorID)
	report := func(check string, agent control.Agent) {
		if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: agent.ID, CheckID: check, Title: "Check " + check,
			Severity: "low", Status: "failed",
		}); err != nil {
			t.Fatalf("report %s: %v", check, err)
		}
	}
	for _, agent := range []control.Agent{f.prodAgent, f.stageAgent, other.prodAgent} {
		if _, err := store.UpdateAgent(ctx, actorID, agent.ID, control.AgentPatch{Alias: new("alias of " + agent.Hostname)}); err != nil {
			t.Fatal(err)
		}
	}
	report("own", f.prodAgent)
	report("other-environment", f.stageAgent)
	// The finding names the local application but the other agent's real
	// environment, so only the application can tell the agent is foreign.
	if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
		ApplicationID: f.app.ID, EnvironmentID: other.prod.ID, AgentID: other.prodAgent.ID, CheckID: "other-application", Title: "Check other-application",
		Severity: "low", Status: "failed",
	}); err != nil {
		t.Fatalf("report other-application: %v", err)
	}

	page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil || page.Total != 3 {
		t.Fatalf("list: %#v (%v)", page, err)
	}
	for _, finding := range page.Items {
		wantHostname, wantAlias := "", ""
		if finding.CheckID == "own" {
			wantHostname, wantAlias = f.prodAgent.Hostname, "alias of "+f.prodAgent.Hostname
		}
		if finding.AgentHostname != wantHostname || finding.AgentAlias != wantAlias || (wantHostname == "" && finding.AgentDisplayName() != finding.AgentID) {
			t.Fatalf("%s borrowed an agent name from another scope: %#v", finding.CheckID, finding)
		}
	}
}

// InventoryAfterAgentDeletion checks that deleting an agent leaves its
// dependencies without an agent and removes its baseline findings.
func InventoryAfterAgentDeletion(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "npm"})
	for _, agent := range []control.Agent{f.prodAgent, f.stageAgent} {
		env := f.prod
		if agent.ID == f.stageAgent.ID {
			env = f.stage
		}
		if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: env.ID, AgentID: agent.ID, CheckID: "check", Title: "Check", Severity: "low", Status: "failed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.DeleteAgents(ctx, actorID, []string{f.prodAgent.ID}); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	dep := dependencyByName(t, store, f.app.ID, "lib")
	if dep.AgentID != "" || dep.EnvironmentID != f.prod.ID {
		t.Fatalf("the dependency keeps its environment but loses the deleted agent: %#v", dep)
	}
	page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil || page.Total != 1 || page.Items[0].AgentID != f.stageAgent.ID {
		t.Fatalf("only the surviving agent's findings remain: %#v (%v)", page, err)
	}
}

// InventoryResultsAreIndependentCopies checks that changing a value a store
// returned, from ingest, list or stream, never changes what it holds.
func InventoryResultsAreIndependentCopies(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	query := control.DependencyQuery{ApplicationID: f.app.ID}
	vandalize := func(dep control.Dependency) {
		dep.Vulnerabilities[0].Severity = "low"
		dep.Vulnerabilities[0].KnownExploited = false
		dep.Licenses[0] = "vandalized"
	}
	ingested := ingestDependency(t, store, control.Dependency{
		ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "npm", Licenses: []string{"MIT"},
		Vulnerabilities: []control.DependencyVulnerability{{ID: "CVE-1", Severity: "critical", KnownExploited: true}},
	})
	vandalize(ingested)
	vandalize(listDependencies(t, store, query).Items[0])
	if err := store.StreamDependencies(ctx, query, func(dep control.Dependency) error { vandalize(dep); return nil }); err != nil {
		t.Fatal(err)
	}
	got := listDependencies(t, store, query).Items[0]
	if got.Vulnerabilities[0].Severity != "critical" || !got.Vulnerabilities[0].KnownExploited || got.Licenses[0] != "MIT" || got.MaxSeverity != "critical" {
		t.Fatalf("a caller changed stored state through a result: %#v", got)
	}

	attributes := func() map[string]any {
		return map[string]any{"limits": map[string]any{"max": 1}, "paths": []any{"/a"}}
	}
	damage := func(finding control.BaselineFinding) {
		finding.Attributes["limits"].(map[string]any)["max"] = 99
		finding.Attributes["paths"].([]any)[0] = "/vandalized"
		finding.Attributes["added"] = true
	}
	input := control.BaselineFinding{
		ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "check", Title: "Check",
		Severity: "low", Status: "failed", Attributes: attributes(),
	}
	finding, err := store.IngestBaselineFinding(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	damage(finding)
	damage(input)
	page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil {
		t.Fatal(err)
	}
	damage(page.Items[0])
	again, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(attributes())
	gotJSON, _ := json.Marshal(again.Items[0].Attributes)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("a caller changed stored attributes through a result: %s, want %s", gotJSON, wantJSON)
	}
}

// DependencyKeepsEveryReportedVulnerability checks that ingest keeps the
// records and scores exactly as reported.
func DependencyKeepsEveryReportedVulnerability(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	f := newInventoryFixture(t, store, actorID)
	ingestDependency(t, store, control.Dependency{
		ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "zlib", Version: "1", Ecosystem: "maven",
		Vulnerabilities: []control.DependencyVulnerability{
			{ID: "CVE-1", Severity: "high", CVSS: 8.84},
			{ID: "CVE-1", Severity: "high", CVSS: 7.5, FixedVersion: "2.0"},
		},
	})
	got := dependencyByName(t, store, f.app.ID, "zlib")
	if len(got.Vulnerabilities) != 2 || got.Vulnerabilities[0].CVSS != 8.84 || got.Vulnerabilities[1].FixedVersion != "2.0" || got.MaxCVSS() != 8.84 {
		t.Fatalf("every record and score is kept as reported: %#v", got.Vulnerabilities)
	}
	// An unrounded score is what the list sorts on: the lower score has the
	// earlier name, so only the score can put the other package first.
	ingestDependency(t, store, control.Dependency{
		ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "alpha", Version: "1", Ecosystem: "maven",
		Vulnerabilities: []control.DependencyVulnerability{{ID: "CVE-2", Severity: "high", CVSS: 8.8}},
	})
	requireNames(t, "8.84 outranks 8.8", dependencyNames(listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID})), "zlib", "alpha")
}

// DependencyRiskAggregates checks the cross-vulnerability rules: the worst
// severity and any known-exploited flag decide a dependency whatever their
// position, and the summary counts dependencies, not vulnerabilities.
func DependencyRiskAggregates(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	report := func(name string, vulnerabilities ...control.DependencyVulnerability) {
		ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: name, Version: "1", Ecosystem: "maven", Vulnerabilities: vulnerabilities})
	}
	report("kev-behind-critical",
		control.DependencyVulnerability{ID: "CVE-A", Severity: "critical", CVSS: 9.9},
		control.DependencyVulnerability{ID: "CVE-B", Severity: "low", CVSS: 2, KnownExploited: true})
	report("two-kev",
		control.DependencyVulnerability{ID: "CVE-C", Severity: "high", KnownExploited: true},
		control.DependencyVulnerability{ID: "CVE-D", Severity: "medium", KnownExploited: true})
	report("plain", control.DependencyVulnerability{ID: "CVE-E", Severity: "high"})

	behind := dependencyByName(t, store, f.app.ID, "kev-behind-critical")
	if !behind.KnownExploited || behind.MaxSeverity != "critical" || behind.Vulnerabilities[0].KnownExploited {
		t.Fatalf("a known-exploited low behind a critical still flags the dependency: %#v", behind)
	}
	yes := true
	exploited := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, KnownExploited: &yes})
	requireNames(t, "known exploited filter", dependencyNames(exploited), "kev-behind-critical", "two-kev")
	summary, err := store.DependencySummary(ctx, control.DependencyQuery{ApplicationID: f.app.ID})
	if err != nil || summary.KnownExploitedCount != 2 || summary.VulnerableCount != 3 {
		t.Fatalf("the summary counts dependencies, not vulnerabilities: %#v (%v)", summary, err)
	}
	if _, err := store.DependencySummary(tenancy.WithScope(ctx, tenancy.Scope{f.app.ID}), control.DependencyQuery{}); err != nil {
		t.Fatal(err)
	}
}

// BaselineSearchMatchesEachField checks that q finds a finding by its check
// id, its title or its resource on its own.
func BaselineSearchMatchesEachField(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	for _, finding := range []control.BaselineFinding{
		{CheckID: "jvm.heap", Title: "Memory ceiling", Resource: "/proc/a"},
		{CheckID: "net.tls", Title: "Certificate expiry", Resource: "/etc/ssl"},
		{CheckID: "fs.perm", Title: "File modes", Resource: "/var/secret"},
	} {
		finding.ApplicationID, finding.EnvironmentID, finding.AgentID = f.app.ID, f.prod.ID, f.prodAgent.ID
		finding.Severity, finding.Status = "low", "failed"
		if _, err := store.IngestBaselineFinding(ctx, finding); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]string{"jvm.heap": "jvm.heap", "expiry": "net.tls", "VAR/SECRET": "fs.perm"} {
		page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID, Q: q})
		if err != nil || page.Total != 1 || page.Items[0].CheckID != want {
			t.Fatalf("q=%q: expected only %s, got %#v (%v)", q, want, page, err)
		}
	}
}

// DependencyLegacyRowAdoption checks that an attributed report adopts the
// package's unattributed row only when it is newer than that row, and
// otherwise gets a row of its own. Two environments reporting the same
// package in either order must end in the same state.
func DependencyLegacyRowAdoption(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	f := newInventoryFixture(t, store, actorID)
	noon := time.Now().UTC().Truncate(time.Second)
	at := func(minutes int) time.Time { return noon.Add(time.Duration(minutes) * time.Minute) }
	environments := map[string]string{"": "unknown", f.prod.ID: "prod", f.stage.ID: "stage"}
	type report struct {
		agent   control.Agent
		minutes int
	}
	state := func(name string) []string {
		var rows []string
		for _, dep := range listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID, Q: name}).Items {
			rows = append(rows, fmt.Sprintf("%s %s @%d", environments[dep.EnvironmentID], dep.PackagePath, int(dep.ObservedAt.Sub(noon).Minutes())))
		}
		slices.Sort(rows)
		return rows
	}
	run := func(name string, reports ...report) []string {
		ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, Name: name, Version: "1", Ecosystem: "maven", PackagePath: "legacy.jar", ObservedAt: at(10)})
		for _, r := range reports {
			ingestDependency(t, store, control.Dependency{
				ApplicationID: f.app.ID, AgentID: r.agent.ID, Name: name, Version: "1", Ecosystem: "maven",
				PackagePath: environments[r.agent.EnvironmentID] + ".jar", ObservedAt: at(r.minutes),
			})
		}
		return state(name)
	}
	for _, tc := range []struct {
		name        string
		prod, stage int
		want        []string
		legacyLeft  bool
		explanation string
	}{
		{"stale-prod", 0, 20, []string{"prod prod.jar @0", "stage stage.jar @20"}, false, "the older report must keep its own row while the newer one adopts the legacy row"},
		{"both-older", 0, 5, []string{"prod prod.jar @0", "stage stage.jar @5", "unknown legacy.jar @10"}, true, "reports older than the legacy row leave it alone"},
		{"both-newer", 20, 30, []string{"prod prod.jar @20", "stage stage.jar @30"}, false, "newer reports adopt it, then get one row each"},
	} {
		prod, stage := report{f.prodAgent, tc.prod}, report{f.stageAgent, tc.stage}
		if got := run(tc.name+"-prod-first", prod, stage); !slices.Equal(got, tc.want) {
			t.Fatalf("%s, production first: %s\n got %v\nwant %v", tc.name, tc.explanation, got, tc.want)
		}
		if got := run(tc.name+"-stage-first", stage, prod); !slices.Equal(got, tc.want) {
			t.Fatalf("%s, staging first: %s\n got %v\nwant %v", tc.name, tc.explanation, got, tc.want)
		}
	}
}

// ObservationTimesAreMicroseconds checks the one precision policy: observation
// times are cut to the microsecond when a report arrives, so two instants that
// differ below it are equal, the later arrival wins, and the answer to a
// report is the value a later read returns. Postgres stores nothing finer.
func ObservationTimesAreMicroseconds(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	later := time.Date(2026, 12, 19, 12, 0, 0, 123456900, time.UTC)
	earlier := time.Date(2026, 12, 19, 12, 0, 0, 123456100, time.UTC)
	wantStored := time.Date(2026, 12, 19, 12, 0, 0, 123456000, time.UTC)

	ingestDependency(t, store, control.Dependency{
		ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "maven", PackagePath: "critical.jar", ObservedAt: later,
		Vulnerabilities: []control.DependencyVulnerability{{ID: "CVE-1", Severity: "critical"}},
	})
	answer := ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "maven", PackagePath: "clean.jar", ObservedAt: earlier})
	stored := dependencyByName(t, store, f.app.ID, "lib")
	if stored.PackagePath != "clean.jar" || stored.MaxSeverity != "" {
		t.Fatalf("equal at the microsecond, the later arrival wins: %#v", stored)
	}
	if !stored.ObservedAt.Equal(wantStored) || !answer.ObservedAt.Equal(stored.ObservedAt) {
		t.Fatalf("the answer %v and the stored value %v must both be %v", answer.ObservedAt, stored.ObservedAt, wantStored)
	}

	report := func(status string, observed time.Time) control.BaselineFinding {
		finding, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "tls", Title: "TLS", Severity: "high", Status: status, ObservedAt: observed,
		})
		if err != nil {
			t.Fatal(err)
		}
		return finding
	}
	report("failed", later)
	answerFinding := report("passed", earlier)
	page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil || page.Total != 1 {
		t.Fatalf("list findings: %#v (%v)", page, err)
	}
	if page.Items[0].Status != "passed" {
		t.Fatalf("equal at the microsecond, the later arrival wins: %#v", page.Items[0])
	}
	if !page.Items[0].ObservedAt.Equal(wantStored) || !answerFinding.ObservedAt.Equal(wantStored) {
		t.Fatalf("finding times: answer %v, stored %v, want %v", answerFinding.ObservedAt, page.Items[0].ObservedAt, wantStored)
	}
}

// StaleReportsAreNotAudited checks that a report overtaken by a newer
// observation changes nothing, in the audit log as well: the log must not
// describe a mutation that did not happen.
func StaleReportsAreNotAudited(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	noon := time.Now().UTC().Truncate(time.Second)
	audited := func(action, resource string) int {
		logs, err := store.ListAuditLogs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(slices.DeleteFunc(logs, func(entry control.AuditLog) bool { return entry.Action != action || entry.Resource != resource }))
	}

	finding := func(status string, observed time.Time) control.BaselineFinding {
		stored, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "tls", Title: "TLS", Severity: "high", Status: status, ObservedAt: observed,
		})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	failed := finding("failed", noon.Add(time.Minute))
	stale := finding("passed", noon)
	if stale.ID != failed.ID || stale.Status != "failed" {
		t.Fatalf("a stale report answers with the stored finding: %#v", stale)
	}
	if got := audited("baseline.ingest", failed.ID); got != 1 {
		t.Fatalf("a stale baseline report was audited: %d entries, want the one of the report that was stored", got)
	}

	fresh := ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "maven", ObservedAt: noon.Add(time.Minute)})
	ingestDependency(t, store, control.Dependency{ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "maven", ObservedAt: noon})
	if got := audited("dependency.ingest", fresh.ID); got != 1 {
		t.Fatalf("a stale dependency report was audited: %d entries, want 1", got)
	}
}

// ReportsAfterAgentDeletion checks the lifecycle invariant that deleting an
// agent cannot be undone by a report that was authorized just before: the
// store refuses it as it refuses any unknown agent and writes nothing.
func ReportsAfterAgentDeletion(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	if err := store.AuthorizeAgent(ctx, f.app.ID, f.app.Secret, f.prod.ID, f.prodAgent.ID); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if _, err := store.DeleteAgents(ctx, actorID, []string{f.prodAgent.ID}); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	if _, err := store.IngestDependency(ctx, control.Dependency{ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "npm"}); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("a dependency report of a deleted agent: %v, want agent not found", err)
	}
	if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
		ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "check", Title: "Check", Severity: "low", Status: "failed",
	}); !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("a finding of a deleted agent: %v, want agent not found", err)
	}
	if page := listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID}); page.Total != 0 {
		t.Fatalf("the refused report left a dependency behind: %#v", page)
	}
	findings, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil || findings.Total != 0 {
		t.Fatalf("the refused report left a finding behind: %#v (%v)", findings, err)
	}
}

// BaselineReingestDropsDerivedAgentNames checks that the agent's hostname and
// alias are always read from the agent, never kept from an enriched finding a
// caller ingests again: re-ingested under a scope the agent does not belong
// to, the finding has no agent name.
func BaselineReingestDropsDerivedAgentNames(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	if _, err := store.UpdateAgent(ctx, actorID, f.prodAgent.ID, control.AgentPatch{Alias: new("front door")}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
		ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "check", Title: "Check", Severity: "low", Status: "failed",
	}); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil || page.Total != 1 || page.Items[0].AgentHostname != f.prodAgent.Hostname || page.Items[0].AgentAlias != "front door" {
		t.Fatalf("the finding of its own agent carries the agent's names: %#v (%v)", page, err)
	}
	enriched := page.Items[0]
	enriched.EnvironmentID = f.stage.ID
	if _, err := store.IngestBaselineFinding(ctx, enriched); err != nil {
		t.Fatal(err)
	}
	page, err = store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID, EnvironmentID: f.stage.ID})
	if err != nil || page.Total != 1 {
		t.Fatalf("list the re-ingested finding: %#v (%v)", page, err)
	}
	if got := page.Items[0]; got.AgentHostname != "" || got.AgentAlias != "" {
		t.Fatalf("the agent's names outlived the ownership that justified them: %#v", got)
	}
}

// InventoryInputsAndStaleAnswersAreCopies checks the two ways a caller could
// still reach stored state: containers it passed in, of any JSON-compatible
// type, and the answer to a report that was overtaken.
func InventoryInputsAndStaleAnswersAreCopies(t *testing.T, store control.Store, actorID string) {
	t.Helper()
	ctx := t.Context()
	f := newInventoryFixture(t, store, actorID)
	noon := time.Now().UTC().Truncate(time.Second)
	storedAttributes := func(check string) string {
		page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID, Q: check})
		if err != nil || page.Total != 1 {
			t.Fatalf("finding %s: %#v (%v)", check, page, err)
		}
		encoded, _ := json.Marshal(page.Items[0].Attributes)
		return string(encoded)
	}

	paths := []string{"/safe"}
	labels := map[string]string{"tier": "web"}
	rules := []map[string]any{{"id": 1}}
	if _, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
		ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "typed", Title: "Typed", Severity: "low", Status: "failed",
		Attributes: map[string]any{"paths": paths, "labels": labels, "rules": rules},
	}); err != nil {
		t.Fatal(err)
	}
	paths[0], labels["tier"], rules[0]["id"] = "/vandalized", "vandalized", 99
	const want = `{"labels":{"tier":"web"},"paths":["/safe"],"rules":[{"id":1}]}`
	if got := storedAttributes("typed"); got != want {
		t.Fatalf("typed containers the caller kept changed the stored attributes: %s, want %s", got, want)
	}

	// The answer to a report overtaken by a newer one is a copy as well.
	report := func(observed time.Time, attributes map[string]any) control.BaselineFinding {
		finding, err := store.IngestBaselineFinding(ctx, control.BaselineFinding{
			ApplicationID: f.app.ID, EnvironmentID: f.prod.ID, AgentID: f.prodAgent.ID, CheckID: "stale", Title: "Stale", Severity: "low", Status: "failed",
			ObservedAt: observed, Attributes: attributes,
		})
		if err != nil {
			t.Fatal(err)
		}
		return finding
	}
	report(noon.Add(time.Minute), map[string]any{"nested": map[string]any{"n": 1}, "list": []any{"a"}})
	stale := report(noon, nil)
	stale.Attributes["nested"].(map[string]any)["n"] = 99
	stale.Attributes["list"].([]any)[0] = "vandalized"
	stale.Attributes["added"] = true
	if got := storedAttributes("stale"); got != `{"list":["a"],"nested":{"n":1}}` {
		t.Fatalf("changing the answer to a stale report changed the stored attributes: %s", got)
	}

	report2 := func(observed time.Time) control.Dependency {
		return ingestDependency(t, store, control.Dependency{
			ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "npm", Licenses: []string{"MIT"},
			Vulnerabilities: []control.DependencyVulnerability{{ID: "CVE-1", Severity: "critical", KnownExploited: true}}, ObservedAt: observed,
		})
	}
	report2(noon.Add(time.Minute))
	staleDep := report2(noon)
	staleDep.Vulnerabilities[0].Severity = "low"
	staleDep.Licenses[0] = "vandalized"
	got := dependencyByName(t, store, f.app.ID, "lib")
	if got.Vulnerabilities[0].Severity != "critical" || got.Licenses[0] != "MIT" {
		t.Fatalf("changing the answer to a stale dependency report changed the stored one: %#v", got)
	}
}
