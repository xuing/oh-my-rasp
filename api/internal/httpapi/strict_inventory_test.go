package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// inventoryClient reports dependencies and findings the way agents do and
// reads them back as the administrator.
type inventoryClient struct {
	*testClient
	token   string
	agentID string
}

func newInventoryClient(t *testing.T) inventoryClient {
	t.Helper()
	client := newTestClient(t)
	return inventoryClient{
		testClient: client,
		token:      client.login(t),
		agentID:    client.registerAgent(t, defaultAppHeaders(), "env_default", "inventory-1"),
	}
}

func (c inventoryClient) report(t *testing.T, name string, vulnerabilities ...map[string]any) {
	t.Helper()
	body := map[string]any{"application_id": "app_default", "agent_id": c.agentID, "name": name, "version": "1.0", "ecosystem": "maven"}
	if len(vulnerabilities) > 0 {
		body["vulnerabilities"] = vulnerabilities
	}
	c.requestWithHeaders(t, http.MethodPost, "/api/v1/dependencies", defaultAppHeaders(), body)
}

func (c inventoryClient) get(t *testing.T, path string) map[string]any {
	t.Helper()
	return c.request(t, http.MethodGet, path, c.token, nil)
}

func vulnerability(id, severity string, cvss float64, exploited bool) map[string]any {
	return map[string]any{"id": id, "severity": severity, "cvss": cvss, "known_exploited": exploited}
}

func itemNames(t *testing.T, list map[string]any) []string {
	t.Helper()
	names := []string{}
	for _, item := range arrayValue(t, list, "items") {
		names = append(names, item.(map[string]any)["name"].(string))
	}
	return names
}

func fieldPaths(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Fields []struct{ Path, Code string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	paths := []string{}
	for _, field := range body.Fields {
		paths = append(paths, field.Path+":"+field.Code)
	}
	return paths
}

func TestListDependenciesCarriesSortedVulnerabilitiesAndComputedRisk(t *testing.T) {
	c := newInventoryClient(t)
	// The critical known-exploited vulnerability arrives behind a low one.
	c.report(t, "log4j-core", vulnerability("CVE-LOW", "low", 3.1, false), vulnerability("CVE-KEV", "critical", 9.8, true))
	c.report(t, "spring-web", vulnerability("CVE-H", "high", 7.5, false))
	c.report(t, "guava")

	list := c.get(t, "/api/v1/dependencies")
	requireNamesEqual(t, itemNames(t, list), "log4j-core", "spring-web", "guava")
	if list["total"].(float64) != 3 {
		t.Fatalf("total: %#v", list["total"])
	}
	items := arrayValue(t, list, "items")
	log4j := items[0].(map[string]any)
	vulnerabilities := arrayValue(t, log4j, "vulnerabilities")
	first := vulnerabilities[0].(map[string]any)
	if first["id"] != "CVE-KEV" || first["severity"] != "critical" || first["cvss"].(float64) != 9.8 || first["known_exploited"] != true {
		t.Fatalf("first vulnerability: %#v", first)
	}
	if log4j["max_severity"] != "critical" || log4j["known_exploited"] != true || log4j["environment_id"] != "env_default" || log4j["agent_id"] != c.agentID {
		t.Fatalf("computed risk: %#v", log4j)
	}
	guava := items[2].(map[string]any)
	if _, has := guava["max_severity"]; has || guava["known_exploited"] != false || len(arrayValue(t, guava, "vulnerabilities")) != 0 {
		t.Fatalf("a clean dependency has no severity: %#v", guava)
	}
}

func TestDependencyListSummaryAndExportShareOneFilterSet(t *testing.T) {
	c := newInventoryClient(t)
	c.report(t, "log4j-core", vulnerability("CVE-KEV", "critical", 9.8, true))
	c.report(t, "spring-web", vulnerability("CVE-H", "high", 7.5, false))
	c.report(t, "mystery", vulnerability("GHSA-1", "bogus", 0, false))
	c.report(t, "guava")
	c.requestWithHeaders(t, http.MethodPost, "/api/v1/dependencies", defaultAppHeaders(), map[string]any{"application_id": "app_default", "agent_id": c.agentID, "name": "lodash", "version": "4", "ecosystem": "npm"})

	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"", []string{"log4j-core", "spring-web", "mystery", "guava", "lodash"}},
		{"application_id=app_default&environment_id=env_default", []string{"log4j-core", "spring-web", "mystery", "guava", "lodash"}},
		{"q=SPRING", []string{"spring-web"}},
		{"ecosystem=npm", []string{"lodash"}},
		{"min_severity=high", []string{"log4j-core", "spring-web"}},
		{"vulnerable=true", []string{"log4j-core", "spring-web", "mystery"}},
		{"vulnerable=false", []string{"guava", "lodash"}},
		{"known_exploited=true", []string{"log4j-core"}},
		{"known_exploited=false&ecosystem=maven", []string{"spring-web", "mystery", "guava"}},
	} {
		list := c.get(t, "/api/v1/dependencies?"+tc.query)
		requireNamesEqual(t, itemNames(t, list), tc.want...)
		summary := c.get(t, "/api/v1/dependencies/summary?"+tc.query)
		if int(summary["dependency_count"].(float64)) != len(tc.want) || int(list["total"].(float64)) != len(tc.want) {
			t.Fatalf("%q: list total %v and summary count %v differ from %d", tc.query, list["total"], summary["dependency_count"], len(tc.want))
		}
		rec := c.raw(t, http.MethodGet, "/api/v1/dependencies/export?"+tc.query, c.token, nil, nil)
		var exported []string
		seen := map[string]bool{}
		for _, row := range parseCSV(t, rec)[1:] {
			if !seen[row[2]] {
				seen[row[2]] = true
				exported = append(exported, row[2])
			}
		}
		requireNamesEqual(t, exported, tc.want...)
	}

	summary := c.get(t, "/api/v1/dependencies/summary")
	severities := objectValue(t, summary, "by_max_severity")
	if summary["vulnerable_count"].(float64) != 3 || summary["known_exploited_count"].(float64) != 1 ||
		severities["critical"].(float64) != 1 || severities["high"].(float64) != 1 || severities["medium"].(float64) != 0 || severities["low"].(float64) != 0 || severities["unknown"].(float64) != 1 {
		t.Fatalf("summary: %#v", summary)
	}
	ecosystems := arrayValue(t, summary, "by_ecosystem")
	if len(ecosystems) != 2 || ecosystems[0].(map[string]any)["key"] != "maven" || ecosystems[0].(map[string]any)["count"].(float64) != 4 {
		t.Fatalf("ecosystems: %#v", ecosystems)
	}

	// Paging keeps the total of the whole filter set.
	page := c.get(t, "/api/v1/dependencies?limit=2&offset=1")
	requireNamesEqual(t, itemNames(t, page), "spring-web", "mystery")
	if page["total"].(float64) != 5 {
		t.Fatalf("paged total: %v", page["total"])
	}
}

func TestDependencyFiltersAreValidated(t *testing.T) {
	c := newInventoryClient(t)
	long := strings.Repeat("x", 201)
	for _, tc := range []struct {
		path, want string
	}{
		{"/api/v1/dependencies?min_severity=info", "/min_severity:invalid"},
		{"/api/v1/dependencies?min_severity=HIGH", "/min_severity:invalid"},
		{"/api/v1/dependencies/summary?min_severity=%20high", "/min_severity:invalid"},
		{"/api/v1/dependencies/export?min_severity=Critical", "/min_severity:invalid"},
		{"/api/v1/dependencies?q=" + strings.Repeat("x", 200) + "%20", "/q:too_long"},
		{"/api/v1/baseline-findings?severity=CRITICAL", "/severity:invalid"},
		{"/api/v1/baseline-findings?status=FAILED", "/status:invalid"},
		{"/api/v1/baseline-findings?q=" + strings.Repeat("x", 200) + "%20", "/q:too_long"},
		{"/api/v1/dependencies?limit=0", "/limit:out_of_range"},
		{"/api/v1/dependencies?limit=501", "/limit:out_of_range"},
		{"/api/v1/dependencies?offset=-1", "/offset:out_of_range"},
		{"/api/v1/dependencies?q=" + long, "/q:too_long"},
		{"/api/v1/dependencies/summary?q=" + long, "/q:too_long"},
		{"/api/v1/dependencies/export?min_severity=none", "/min_severity:invalid"},
		{"/api/v1/dependencies?environment_id=env_default", "/application_id:required"},
		{"/api/v1/baseline-findings?severity=none", "/severity:invalid"},
		{"/api/v1/baseline-findings?status=open", "/status:invalid"},
		{"/api/v1/baseline-findings?limit=1000", "/limit:out_of_range"},
	} {
		if got := fieldPaths(t, c.raw(t, http.MethodGet, tc.path, c.token, nil, nil)); len(got) != 1 || got[0] != tc.want {
			t.Fatalf("%s: expected %s, got %v", tc.path, tc.want, got)
		}
	}
}

func parseCSV(t *testing.T, rec *httptest.ResponseRecorder) [][]string {
	t.Helper()
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("expected CSV, got %d %q: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	return rows
}

func TestExportDependenciesStreamsEveryRowWithOneLinePerVulnerability(t *testing.T) {
	c := newInventoryClient(t)
	c.report(t, "log4j-core", vulnerability("CVE-LOW", "low", 3.1, false), vulnerability("CVE-KEV", "critical", 9.8, true))
	c.report(t, "guava")
	// More rows than the old export's cap of 1,000.
	agent := c.agentOf(t, "app_default")
	for i := range 1100 {
		if _, err := c.store.IngestDependency(agent, control.Dependency{ApplicationID: "app_default", Name: fmt.Sprintf("bulk-%04d", i), Version: "1", Ecosystem: "npm"}); err != nil {
			t.Fatal(err)
		}
	}
	rec := c.raw(t, http.MethodGet, "/api/v1/dependencies/export", c.token, nil, nil)
	rows := parseCSV(t, rec)
	if got := strings.Join(rows[0], ","); got != "application_id,environment_id,name,version,ecosystem,package_path,licenses,vulnerability_id,severity,cvss,known_exploited,fixed_version,last_observed_at" {
		t.Fatalf("header: %s", got)
	}
	// 2 rows of log4j-core, 1 of guava, 1100 bulk ones, plus the header.
	if len(rows) != 1+2+1+1100 {
		t.Fatalf("expected every dependency without a cap, got %d rows", len(rows))
	}
	if rows[1][2] != "log4j-core" || rows[1][7] != "CVE-KEV" || rows[1][8] != "critical" || rows[1][9] != "9.8" || rows[1][10] != "true" {
		t.Fatalf("worst vulnerability first: %v", rows[1])
	}
	if rows[2][2] != "log4j-core" || rows[2][7] != "CVE-LOW" || rows[2][10] != "false" {
		t.Fatalf("one row per vulnerability: %v", rows[2])
	}
	if rows[3][2] != "bulk-0000" && rows[3][2] != "guava" {
		t.Fatalf("dependencies without a vulnerability get one row: %v", rows[3])
	}
	if rec.Header().Get("Content-Disposition") == "" {
		t.Fatal("the export is a download")
	}

	empty := parseCSV(t, c.raw(t, http.MethodGet, "/api/v1/dependencies/export?q=nothing-matches", c.token, nil, nil))
	if len(empty) != 1 {
		t.Fatalf("an empty export is the header alone: %v", empty)
	}
}

func TestExportDependenciesNeutralizesSpreadsheetFormulas(t *testing.T) {
	c := newInventoryClient(t)
	hostile := []string{"=HYPERLINK(\"http://evil\")", "+SUM(1)", "-2+3", "@cmd"}
	// Stores trim what agents send, but the export does not rely on it.
	for _, value := range []string{"\t=1", "\r=1"} {
		if got := csvText(value); got != "'"+value {
			t.Fatalf("csvText(%q) = %q", value, got)
		}
	}
	agent := c.agentOf(t, "app_default")
	for _, name := range hostile {
		if _, err := c.store.IngestDependency(agent, control.Dependency{
			ApplicationID: "app_default", Name: name, Version: "-1.0", Ecosystem: "npm", PackagePath: "=x", Licenses: []string{"@mit"},
			Vulnerabilities: []control.DependencyVulnerability{{ID: "=CVE", Severity: "high", FixedVersion: "+2"}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	rows := parseCSV(t, c.raw(t, http.MethodGet, "/api/v1/dependencies/export", c.token, nil, nil))
	if len(rows) != 1+len(hostile) {
		t.Fatalf("rows: %d", len(rows))
	}
	for _, row := range rows[1:] {
		for column, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Fatalf("column %s starts a formula: %q in %v", rows[0][column], cell, row)
			}
		}
		if !strings.HasPrefix(row[3], "'-1.0") || row[5] != "'=x" || row[6] != "'@mit" || row[7] != "'=CVE" || row[11] != "'+2" {
			t.Fatalf("text cells are prefixed, not altered: %v", row)
		}
	}
}

// brokenStream yields some dependencies and then fails.
type brokenStream struct {
	control.Store
	after int
}

func (s brokenStream) StreamDependencies(ctx context.Context, query control.DependencyQuery, visit func(control.Dependency) error) error {
	yielded := 0
	err := s.Store.StreamDependencies(ctx, query, func(dep control.Dependency) error {
		if yielded == s.after {
			return errors.New("connection reset by peer at 10.0.0.1")
		}
		yielded++
		return visit(dep)
	})
	return err
}

func TestExportDependenciesFailureIsNeverPassedOffAsACompleteFile(t *testing.T) {
	store := testStore(t, time.Now)
	agent := storetest.AsAgentOf(t, store, seededApp)
	for _, name := range []string{"a", "b", "c"} {
		if _, err := store.IngestDependency(agent, control.Dependency{ApplicationID: "app_default", Name: name, Version: "1", Ecosystem: "npm"}); err != nil {
			t.Fatal(err)
		}
	}
	serve := func(after int) (rec *httptest.ResponseRecorder, aborted any) {
		server := NewServer(brokenStream{Store: store, after: after}, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)))
		client := newTestClientWithServer(t, server)
		token := client.login(t)
		defer func() { aborted = recover() }()
		return client.raw(t, http.MethodGet, "/api/v1/dependencies/export", token, nil, nil), nil
	}

	// Before the first row the failure is an ordinary error answer that
	// leaks nothing of the driver's message.
	rec, aborted := serve(0)
	if aborted != nil {
		t.Fatalf("an early failure must answer normally, got panic %v", aborted)
	}
	assertErrorBody(t, rec, http.StatusInternalServerError, map[string]any{"error": "internal_error", "message": "The server could not complete the request."})

	// After the first row the status line is gone: the response is cut off.
	if _, aborted := serve(1); aborted != http.ErrAbortHandler {
		t.Fatalf("a late failure must abort the response, got %v", aborted)
	}
}

func TestBaselineFindingsListNamesTheReportingAgent(t *testing.T) {
	c := newInventoryClient(t)
	if _, err := editAgent(c.adminActor(t).In(t.Context()), c.store, c.agentID, control.AgentPatch{Alias: new("checkout canary")}); err != nil {
		t.Fatal(err)
	}
	report := func(check, severity, status string) string {
		finding := c.requestWithHeaders(t, http.MethodPost, "/api/v1/baseline-findings", defaultAppHeaders(), map[string]any{
			"application_id": "app_default", "environment_id": "env_default", "agent_id": c.agentID, "check_id": check,
			"title": "Title of " + check, "severity": severity, "status": status, "resource": "r",
		})
		return stringValue(t, finding, "id")
	}
	id := report("jvm.b", "medium", "warning")
	report("jvm.a", "critical", "failed")
	report("jvm.c", "info", "passed")
	if again := report("jvm.b", "medium", "passed"); again != id {
		t.Fatalf("re-reporting must keep the finding id, %s -> %s", id, again)
	}

	list := c.get(t, "/api/v1/baseline-findings?application_id=app_default&environment_id=env_default")
	items := arrayValue(t, list, "items")
	if list["total"].(float64) != 3 || len(items) != 3 {
		t.Fatalf("list: %#v", list)
	}
	var checks []string
	for _, item := range items {
		checks = append(checks, item.(map[string]any)["check_id"].(string))
	}
	requireNamesEqual(t, checks, "jvm.a", "jvm.b", "jvm.c")
	agent := items[0].(map[string]any)["agent"].(map[string]any)
	if agent["id"] != c.agentID || agent["display_name"] != "checkout canary" || agent["hostname"] != "inventory-1" {
		t.Fatalf("agent: %#v", agent)
	}
	if second := c.get(t, "/api/v1/baseline-findings?limit=1&offset=1&status=passed"); second["total"].(float64) != 2 || len(arrayValue(t, second, "items")) != 1 {
		t.Fatalf("paging: %#v", second)
	}
	requireNamesEqual(t, findingChecks(t, c.get(t, "/api/v1/baseline-findings?q=TITLE+OF+JVM.C")), "jvm.c")
	requireNamesEqual(t, findingChecks(t, c.get(t, "/api/v1/baseline-findings?severity=critical&status=failed")), "jvm.a")
}

// A person reads which checks fail and on how many hosts, the worst first, and
// opens one check to its hosts.
func TestBaselineChecksCountTheirFindingsWorstFirst(t *testing.T) {
	c := newInventoryClient(t)
	second := c.registerAgent(t, defaultAppHeaders(), "env_default", "inventory-2")
	report := func(agent, check, resource, severity, status, title, remediation string, minute int) {
		c.requestWithHeaders(t, http.MethodPost, "/api/v1/baseline-findings", defaultAppHeaders(), map[string]any{
			"application_id": "app_default", "environment_id": "env_default", "agent_id": agent, "check_id": check, "resource": resource,
			"severity": severity, "status": status, "title": title, "remediation": remediation, "category": "jvm",
			"observed_at": time.Date(2026, 5, 30, 12, minute, 0, 0, time.UTC),
		})
	}
	report(c.agentID, "debug.port", "", "info", "failed", "Debug port open", "", 1)
	report(c.agentID, "tls.legacy", "", "critical", "warning", "Legacy TLS allowed", "", 1)
	report(c.agentID, "jmx.auth", "", "critical", "passed", "JMX asks for a password", "", 1)
	report(c.agentID, "ssh.keys", "", "critical", "suppressed", "SSH keys shared", "", 1)
	report(c.agentID, "file.a", "/etc/a", "high", "failed", "Files writable", "", 1)
	report(c.agentID, "file.b", "/etc/a", "high", "failed", "Files readable", "", 1)
	report(c.agentID, "file.b", "/etc/b", "high", "failed", "Files readable", "", 1)
	// The agents disagree about this one: what was observed last names it. It
	// passed there and needs no remediation, but a host that fails does.
	report(second, "jvm.manager", "", "high", "passed", "Security manager", "", 9)
	report(c.agentID, "jvm.manager", "", "medium", "failed", "Old wording", "Start the JVM with a policy.", 2)
	report(c.agentID, "jvm.manager", "/old", "medium", "suppressed", "Older wording", "Old advice", 1)

	counts := func(query string) []string {
		var rows []string
		for _, item := range arrayValue(t, c.get(t, "/api/v1/baseline-checks"+query), "items") {
			check := item.(map[string]any)
			rows = append(rows, fmt.Sprintf("%s %v/%v/%v/%v", check["check_id"], check["failed"], check["warning"], check["passed"], check["suppressed"]))
		}
		return rows
	}
	requireNamesEqual(t, counts(""), "file.b 2/0/0/0", "file.a 1/0/0/0", "jvm.manager 1/0/1/1", "debug.port 1/0/0/0", "tls.legacy 0/1/0/0", "jmx.auth 0/0/1/0", "ssh.keys 0/0/0/1")
	requireNamesEqual(t, counts("?status=failed&severity=high"), "file.b 2/0/0/0", "file.a 1/0/0/0")
	requireNamesEqual(t, counts("?q=%2Fetc%2Fb"), "file.b 1/0/0/0")

	page := c.get(t, "/api/v1/baseline-checks?limit=1&offset=2")
	want := map[string]any{
		"check_id": "jvm.manager", "title": "Security manager", "category": "jvm", "severity": "high", "remediation": "Start the JVM with a policy.",
		"failed": 1.0, "warning": 0.0, "passed": 1.0, "suppressed": 1.0, "observed_at": "2026-05-30T12:09:00Z",
	}
	if items := arrayValue(t, page, "items"); page["total"] != 7.0 || len(items) != 1 || !reflect.DeepEqual(items[0], want) {
		t.Fatalf("the third of seven checks: %v, want %v", page, want)
	}

	var hosts []string
	for _, item := range arrayValue(t, c.get(t, "/api/v1/baseline-findings?check_id=jvm.manager"), "items") {
		finding := item.(map[string]any)
		hosts = append(hosts, objectValue(t, finding, "agent")["display_name"].(string)+" "+finding["status"].(string))
	}
	requireNamesEqual(t, hosts, "inventory-2 passed", "inventory-1 failed", "inventory-1 suppressed")
}

func findingChecks(t *testing.T, list map[string]any) []string {
	t.Helper()
	checks := []string{}
	for _, item := range arrayValue(t, list, "items") {
		checks = append(checks, item.(map[string]any)["check_id"].(string))
	}
	return checks
}

func requireNamesEqual(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

// An app-scoped user's lists, counts and export cover their applications
// only; naming another application hides it like a missing one.
func TestInventoryReadsStayWithinTheCallersApplications(t *testing.T) {
	f := newScopeFixture(t)
	if _, err := f.client.store.IngestDependency(f.client.agentOf(t, "app_default"), control.Dependency{ApplicationID: "app_default", Name: "own-lib", Version: "1", Ecosystem: "npm"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.store.IngestDependency(f.client.agentOf(t, f.app), control.Dependency{ApplicationID: f.app, AgentID: f.agent, Name: "secret-lib", Version: "1", Ecosystem: "npm"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.store.IngestBaselineFinding(f.client.agentOf(t, f.app), control.BaselineFinding{ApplicationID: f.app, EnvironmentID: f.env, AgentID: f.agent, CheckID: "c", Title: "foreign", Severity: "low", Status: "failed"}); err != nil {
		t.Fatal(err)
	}

	list := f.client.request(t, http.MethodGet, "/api/v1/dependencies", f.token, nil)
	requireNamesEqual(t, itemNames(t, list), "own-lib")
	if summary := f.client.request(t, http.MethodGet, "/api/v1/dependencies/summary", f.token, nil); summary["dependency_count"].(float64) != 1 {
		t.Fatalf("summary leaks another application: %#v", summary)
	}
	rows := parseCSV(t, f.client.raw(t, http.MethodGet, "/api/v1/dependencies/export", f.token, nil, nil))
	if len(rows) != 2 || rows[1][2] != "own-lib" {
		t.Fatalf("export leaks another application: %v", rows)
	}
	if findings := f.client.request(t, http.MethodGet, "/api/v1/baseline-findings", f.token, nil); findings["total"].(float64) != 0 {
		t.Fatalf("findings leak another application: %#v", findings)
	}
	if checks := f.client.request(t, http.MethodGet, "/api/v1/baseline-checks", f.token, nil); checks["total"].(float64) != 0 || len(arrayValue(t, checks, "items")) != 0 {
		t.Fatalf("checks leak another application: %#v", checks)
	}
	for _, path := range []string{
		"/api/v1/dependencies?application_id=" + f.app,
		"/api/v1/dependencies/summary?application_id=" + f.app + "&environment_id=" + f.env,
		"/api/v1/dependencies/export?application_id=" + f.app,
		"/api/v1/baseline-findings?application_id=" + f.app,
		"/api/v1/baseline-checks?application_id=" + f.app,
	} {
		assertErrorBody(t, f.client.raw(t, http.MethodGet, path, f.token, nil, nil), http.StatusNotFound, map[string]any{"error": "not_found", "message": "The requested resource does not exist."})
	}
}

// Two environments report different packages: the environment filter of list,
// summary and export keeps them apart.
func TestDependencyEnvironmentFilterSeparatesEnvironments(t *testing.T) {
	c := newInventoryClient(t)
	staging, err := c.store.CreateEnvironment(c.adminActor(t).In(t.Context()), "app_default", control.Environment{Name: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	stagingAgent := c.registerAgent(t, defaultAppHeaders(), staging.ID, "staging-1")
	c.report(t, "prod-only")
	c.requestWithHeaders(t, http.MethodPost, "/api/v1/dependencies", defaultAppHeaders(), map[string]any{
		"application_id": "app_default", "agent_id": stagingAgent, "name": "staging-only", "version": "1.0", "ecosystem": "maven",
	})

	for environment, want := range map[string]string{"env_default": "prod-only", staging.ID: "staging-only"} {
		query := "application_id=app_default&environment_id=" + environment
		requireNamesEqual(t, itemNames(t, c.get(t, "/api/v1/dependencies?"+query)), want)
		if summary := c.get(t, "/api/v1/dependencies/summary?"+query); summary["dependency_count"].(float64) != 1 {
			t.Fatalf("%s: summary %#v", environment, summary)
		}
		rows := parseCSV(t, c.raw(t, http.MethodGet, "/api/v1/dependencies/export?"+query, c.token, nil, nil))
		if len(rows) != 2 || rows[1][2] != want || rows[1][1] != environment {
			t.Fatalf("%s: export %v", environment, rows)
		}
	}
}

// A score keeps every digit the agent reported, from the wire to the list and
// the CSV; a seventh digit is more than a 32-bit float holds.
func TestReportedCVSSKeepsItsDigits(t *testing.T) {
	c := newInventoryClient(t)
	c.report(t, "lib", vulnerability("CVE-1", "high", 8.84, false), vulnerability("CVE-2", "high", 8.8, false), vulnerability("CVE-3", "high", 7.123456789, false))
	list := c.get(t, "/api/v1/dependencies")
	vulnerabilities := arrayValue(t, arrayValue(t, list, "items")[0].(map[string]any), "vulnerabilities")
	if vulnerabilities[0].(map[string]any)["cvss"].(float64) != 8.84 || vulnerabilities[1].(map[string]any)["cvss"].(float64) != 8.8 ||
		vulnerabilities[2].(map[string]any)["cvss"].(float64) != 7.123456789 {
		t.Fatalf("scores: %#v", vulnerabilities)
	}
	rows := parseCSV(t, c.raw(t, http.MethodGet, "/api/v1/dependencies/export", c.token, nil, nil))
	if rows[1][9] != "8.84" || rows[2][9] != "8.8" || rows[3][9] != "7.123456789" {
		t.Fatalf("csv scores: %v", rows[1:])
	}
}

// liveInventory is the API served over a real connection, for tests that need
// a client that can stop reading or a transport with its own deadlines.
type liveInventory struct {
	url, token string
	client     *http.Client
}

func startInventory(t *testing.T, store control.Store, http2 bool) liveInventory {
	t.Helper()
	server := NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)))
	token := newTestClientWithServer(t, server).login(t)
	live := httptest.NewUnstartedServer(server.Routes())
	if http2 {
		live.EnableHTTP2 = true
		live.StartTLS()
	} else {
		live.Start()
	}
	t.Cleanup(live.Close)
	return liveInventory{url: live.URL, token: token, client: live.Client()}
}

func (l liveInventory) exportRequest(ctx context.Context, t *testing.T) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, l.url+"/api/v1/dependencies/export", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+l.token)
	return request
}

// startExport sends the export request without waiting for the answer, so a
// server that holds the response back fails the test at the deadline of ctx
// instead of hanging it.
func (l liveInventory) startExport(ctx context.Context, t *testing.T) <-chan exportAnswer {
	t.Helper()
	request := l.exportRequest(ctx, t)
	answered := make(chan exportAnswer, 1)
	go func() {
		response, err := l.client.Do(request)
		answered <- exportAnswer{response, err}
	}()
	return answered
}

type exportAnswer struct {
	response *http.Response
	err      error
}

// await returns the answer or fails the test when ctx ends first.
func await[T any](ctx context.Context, t *testing.T, what string, from <-chan T) T {
	t.Helper()
	select {
	case value := <-from:
		return value
	case <-ctx.Done():
		t.Fatalf("%s: %v", what, ctx.Err())
		panic("unreachable")
	}
}

func withIdleTimeout(t *testing.T, timeout time.Duration) {
	t.Helper()
	previous := exportIdleTimeout
	exportIdleTimeout = timeout
	t.Cleanup(func() { exportIdleTimeout = previous })
}

// endlessStream yields large dependencies until the visitor refuses one, and
// reports why it stopped.
type endlessStream struct {
	control.Store
	stopped chan error
}

func (s endlessStream) StreamDependencies(_ context.Context, _ control.DependencyQuery, visit func(control.Dependency) error) error {
	dep := control.Dependency{ApplicationID: "app_default", Name: "big", Version: "1", Ecosystem: "npm", PackagePath: strings.Repeat("p", 64<<10)}
	for {
		if err := visit(dep); err != nil {
			s.stopped <- err
			return err
		}
	}
}

// A client that stops reading must not keep the store's stream, and with it a
// database connection, open for ever; the stream ends on the write deadline,
// not for some other reason.
func TestExportDependenciesReleasesTheStreamOfAStalledClient(t *testing.T) {
	withIdleTimeout(t, 300*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	stream := endlessStream{Store: testStore(t, time.Now), stopped: make(chan error, 1)}
	live := startInventory(t, stream, false)

	// The client has the headers and never reads the body.
	answer := await(ctx, t, "the export never started", live.startExport(ctx, t))
	if answer.err != nil {
		t.Fatal(answer.err)
	}
	defer answer.response.Body.Close()
	if err := await(ctx, t, "the stream is still open although the client stopped reading", stream.stopped); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stream must end on the write deadline, got %v", err)
	}
}

// A client that keeps reading, however slowly, is never cut off: the deadline
// measures progress, so the download outlasts several deadline intervals. Once
// the client stops, the stream ends within one more interval.
func TestExportDependenciesAllowsAProgressingDownloadAndStopsAStalledOne(t *testing.T) {
	const timeout = 300 * time.Millisecond
	withIdleTimeout(t, timeout)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stream := endlessStream{Store: testStore(t, time.Now), stopped: make(chan error, 1)}
	live := startInventory(t, stream, false)
	answer := await(ctx, t, "the export never started", live.startExport(ctx, t))
	if answer.err != nil {
		t.Fatal(answer.err)
	}
	defer answer.response.Body.Close()

	// Read a megabyte every 50ms for four deadline intervals.
	buffer := make([]byte, 1<<20)
	for end := time.Now().Add(4 * timeout); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if _, err := io.ReadFull(answer.response.Body, buffer); err != nil {
			t.Fatalf("the download was cut off while the client was reading: %v", err)
		}
		select {
		case err := <-stream.stopped:
			t.Fatalf("the stream ended while the client was reading: %v", err)
		default:
		}
	}
	stoppedAt := time.Now()
	if err := await(ctx, t, "the stream is still open although the client stopped reading", stream.stopped); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stream must end on the write deadline, got %v", err)
	}
	if waited := time.Since(stoppedAt); waited > 10*timeout {
		t.Fatalf("the stalled download was released after %v, want about one deadline interval", waited)
	}
}

// slowStream yields batches of rows with a pause longer than the deadline
// between them, as a store does while the database is still working.
type slowStream struct {
	control.Store
	batches, perBatch int
	pause             time.Duration
}

func (s slowStream) StreamDependencies(ctx context.Context, _ control.DependencyQuery, visit func(control.Dependency) error) error {
	for batch := range s.batches {
		for row := range s.perBatch {
			dep := control.Dependency{ApplicationID: "app_default", Name: fmt.Sprintf("lib-%d-%02d", batch, row), Version: "1", Ecosystem: "npm", PackagePath: strings.Repeat("p", 1024)}
			if err := visit(dep); err != nil {
				return err
			}
		}
		select {
		case <-time.After(s.pause):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// The deadline guards each write, not the time the server spends waiting for
// the database: a client that accepts every byte is never cut off, over
// HTTP/1 and over HTTP/2, which cannot revive a deadline once it fired.
func TestExportDependenciesSurvivesASlowStore(t *testing.T) {
	const timeout = 200 * time.Millisecond
	store := testStore(t, time.Now)
	for name, http2 := range map[string]bool{"http1": false, "http2": true} {
		t.Run(name, func(t *testing.T) {
			withIdleTimeout(t, timeout)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			stream := slowStream{Store: store, batches: 4, perBatch: 20, pause: 3 * timeout / 2}
			live := startInventory(t, stream, http2)
			answer := await(ctx, t, "the export never started", live.startExport(ctx, t))
			if answer.err != nil {
				t.Fatal(answer.err)
			}
			defer answer.response.Body.Close()
			body, err := io.ReadAll(answer.response.Body)
			if err != nil {
				t.Fatalf("the download failed although the client read every byte: %v", err)
			}
			if rows := strings.Count(string(body), ",lib-"); rows != stream.batches*stream.perBatch {
				t.Fatalf("got %d rows, want %d", rows, stream.batches*stream.perBatch)
			}
		})
	}
}

// flushFailingWriter accepts the body and fails only when flushed, as a
// connection does when the peer is gone by the time buffered bytes go out. It
// has the void Flush a real writer has too, which hides the failure from
// callers that use it.
type flushFailingWriter struct {
	header      http.Header
	body        bytes.Buffer
	err         error // returned by FlushError
	deadlineErr error // returned by SetWriteDeadline
}

func (w *flushFailingWriter) Header() http.Header              { return w.header }
func (w *flushFailingWriter) Write(p []byte) (int, error)      { return w.body.Write(p) }
func (w *flushFailingWriter) WriteHeader(int)                  {}
func (w *flushFailingWriter) Flush()                           {}
func (w *flushFailingWriter) FlushError() error                { return w.err }
func (w *flushFailingWriter) SetWriteDeadline(time.Time) error { return w.deadlineErr }

// The last buffered bytes of a small export reach the network only at the
// final flush; when that fails the export is aborted, never reported complete.
// A writer without deadlines has no connection to stall and is served as usual,
// but a deadline that cannot be set on a writer that has them fails the export.
func TestExportDependenciesFailsWhenTheConnectionFails(t *testing.T) {
	store := testStore(t, time.Now)
	if _, err := store.IngestDependency(storetest.AsAgentOf(t, store, seededApp), control.Dependency{ApplicationID: "app_default", Name: "lib", Version: "1", Ecosystem: "npm"}); err != nil {
		t.Fatal(err)
	}
	server := NewServer(store, slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)))
	token := newTestClientWithServer(t, server).login(t)
	broken := errors.New("broken pipe")
	for name, tc := range map[string]struct {
		writer      flushFailingWriter
		wantAborted bool
	}{
		"healthy connection":     {flushFailingWriter{}, false},
		"no deadline support":    {flushFailingWriter{deadlineErr: http.ErrNotSupported}, false},
		"final flush fails":      {flushFailingWriter{err: broken}, true},
		"deadline cannot be set": {flushFailingWriter{deadlineErr: broken}, true},
	} {
		t.Run(name, func(t *testing.T) {
			writer := tc.writer
			writer.header = http.Header{}
			request := httptest.NewRequest(http.MethodGet, "/api/v1/dependencies/export", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			var aborted any
			func() {
				defer func() { aborted = recover() }()
				server.Routes().ServeHTTP(&writer, request)
			}()
			if tc.wantAborted != (aborted == http.ErrAbortHandler) || (aborted != nil && aborted != http.ErrAbortHandler) {
				t.Fatalf("aborted = %v, want %v", aborted, tc.wantAborted)
			}
			if !tc.wantAborted && !strings.Contains(writer.body.String(), "lib") {
				t.Fatalf("the export is incomplete: %q", writer.body.String())
			}
		})
	}
}

// pausedStream yields rows and then waits, as a store does while a query is
// still enumerating.
type pausedStream struct {
	control.Store
	rows    int
	resume  chan struct{}
	started chan struct{}
}

func (s pausedStream) StreamDependencies(ctx context.Context, _ control.DependencyQuery, visit func(control.Dependency) error) error {
	for i := range s.rows {
		if err := visit(control.Dependency{ApplicationID: "app_default", Name: fmt.Sprintf("lib-%03d", i), Version: "1", Ecosystem: "npm", PackagePath: strings.Repeat("p", 100)}); err != nil {
			return err
		}
	}
	close(s.started)
	select {
	case <-s.resume:
	case <-ctx.Done():
	}
	return nil
}

// Rows reach the client while the store is still enumerating; nothing waits
// for the whole result. Every wait is bounded, so a server that holds the
// response back fails the test instead of hanging it.
func TestExportDependenciesSendsRowsBeforeTheEnumerationEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream := pausedStream{Store: testStore(t, time.Now), rows: 200, resume: make(chan struct{}), started: make(chan struct{})}
	live := startInventory(t, stream, false)
	answer := await(ctx, t, "no response while the store was still enumerating", live.startExport(ctx, t))
	if answer.err != nil {
		t.Fatal(answer.err)
	}
	defer answer.response.Body.Close()
	await(ctx, t, "the store never reached its pause", stream.started)
	received := make(chan int, 1)
	go func() {
		buffer := make([]byte, 4096)
		n, _ := io.ReadAtLeast(answer.response.Body, buffer, 1024)
		received <- n
	}()
	if n := await(ctx, t, "no bytes reached the client while the store was still enumerating", received); n < 1024 {
		t.Fatalf("only %d bytes arrived", n)
	}
	close(stream.resume)
	rest, err := io.ReadAll(answer.response.Body)
	if err != nil || !strings.Contains(string(rest), "lib-199") {
		t.Fatalf("the rest of the export: %v (%d bytes)", err, len(rest))
	}
}
