package storetest

import (
	"encoding/json"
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
	report("own", f.prodAgent)
	report("other-environment", f.stageAgent)
	report("other-application", other.prodAgent)

	page, err := store.ListBaselineFindings(ctx, control.BaselineFindingQuery{ApplicationID: f.app.ID})
	if err != nil || page.Total != 3 {
		t.Fatalf("list: %#v (%v)", page, err)
	}
	for _, finding := range page.Items {
		wantHostname := ""
		if finding.CheckID == "own" {
			wantHostname = f.prodAgent.Hostname
		}
		if finding.AgentHostname != wantHostname || (wantHostname == "" && finding.AgentDisplayName() != finding.AgentID) {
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
		ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "lib", Version: "1", Ecosystem: "maven",
		Vulnerabilities: []control.DependencyVulnerability{
			{ID: "CVE-1", Severity: "high", CVSS: 8.84},
			{ID: "CVE-1", Severity: "high", CVSS: 7.5, FixedVersion: "2.0"},
		},
	})
	got := dependencyByName(t, store, f.app.ID, "lib")
	if len(got.Vulnerabilities) != 2 || got.Vulnerabilities[0].CVSS != 8.84 || got.Vulnerabilities[1].FixedVersion != "2.0" || got.MaxCVSS() != 8.84 {
		t.Fatalf("every record and score is kept as reported: %#v", got.Vulnerabilities)
	}
	// An unrounded score is what the list sorts on.
	ingestDependency(t, store, control.Dependency{
		ApplicationID: f.app.ID, AgentID: f.prodAgent.ID, Name: "rival", Version: "1", Ecosystem: "maven",
		Vulnerabilities: []control.DependencyVulnerability{{ID: "CVE-2", Severity: "high", CVSS: 8.8}},
	})
	requireNames(t, "8.84 outranks 8.8", dependencyNames(listDependencies(t, store, control.DependencyQuery{ApplicationID: f.app.ID})), "lib", "rival")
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
