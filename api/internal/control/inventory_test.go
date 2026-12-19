package control_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestNormalizeDependencyRanksEveryVulnerabilityNotTheReportedOrder(t *testing.T) {
	dep := control.NormalizeDependency(control.Dependency{
		Name: " lib ", Ecosystem: " Maven ",
		Vulnerabilities: []control.DependencyVulnerability{
			{ID: "B", Severity: "LOW"},
			{ID: "C", Severity: "high", CVSS: 7.5},
			{ID: "A", Severity: "critical", CVSS: 9.84, KnownExploited: true},
			{ID: "D", Severity: "high", CVSS: 7.5},
			{ID: "E", Severity: "high", CVSS: 12},
			{ID: "", Severity: ""},
		},
	})
	var order []string
	for _, vulnerability := range dep.Vulnerabilities {
		order = append(order, vulnerability.ID)
	}
	// Severity first, then CVSS, then id; a score outside 0..10 is no score.
	if want := []string{"A", "C", "D", "E", "B"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	if dep.Vulnerabilities[0].CVSS != 9.84 || dep.Vulnerabilities[3].CVSS != 0 {
		t.Fatalf("scores: %#v", dep.Vulnerabilities)
	}
	if dep.Name != "lib" || dep.Ecosystem != "maven" || dep.MaxSeverity != "critical" || !dep.KnownExploited || dep.SeverityRank() != 5 || dep.MaxCVSS() != 9.84 {
		t.Fatalf("dependency: %#v", dep)
	}
}

// A vulnerability reported twice keeps both records: the copies can carry
// different remediation, and the risk is computed over all of them.
func TestNormalizeDependencyKeepsRepeatedVulnerabilityIDs(t *testing.T) {
	dep := control.NormalizeDependency(control.Dependency{
		Name: "lib",
		Vulnerabilities: []control.DependencyVulnerability{
			{ID: "CVE-1", Severity: "high", CVSS: 7.1},
			{ID: "CVE-1", Severity: "high", CVSS: 7.1, FixedVersion: "2.0"},
			{ID: "CVE-1", Severity: "critical", KnownExploited: true},
		},
	})
	if len(dep.Vulnerabilities) != 3 || dep.Vulnerabilities[0].Severity != "critical" {
		t.Fatalf("every record survives: %#v", dep.Vulnerabilities)
	}
	fixed := 0
	for _, vulnerability := range dep.Vulnerabilities {
		if vulnerability.FixedVersion == "2.0" {
			fixed++
		}
	}
	if fixed != 1 || dep.MaxSeverity != "critical" || !dep.KnownExploited {
		t.Fatalf("remediation and risk: %#v", dep)
	}
}

// Queries are checked as the caller sent them: the contract's enums are case
// sensitive and its limits count untrimmed text.
func TestInventoryQueriesAreValidatedBeforeTheyAreNormalized(t *testing.T) {
	long := strings.Repeat("x", 200)
	for _, tc := range []struct {
		name  string
		check func() error
		path  string
		code  string
	}{
		{"uppercase minimum severity", func() error {
			_, err := control.NormalizeDependencyQuery(control.DependencyQuery{MinSeverity: "HIGH"})
			return err
		}, "/min_severity", control.FieldInvalidFormat},
		{"padded minimum severity", func() error {
			_, err := control.NormalizeDependencyQuery(control.DependencyQuery{MinSeverity: " high"})
			return err
		}, "/min_severity", control.FieldInvalidFormat},
		{"dependency search that is long only with its padding", func() error {
			_, err := control.NormalizeDependencyQuery(control.DependencyQuery{Q: long + " "})
			return err
		}, "/q", control.FieldTooLong},
		{"padded ecosystem past its limit", func() error {
			_, err := control.NormalizeDependencyQuery(control.DependencyQuery{Ecosystem: strings.Repeat("x", 50) + " "})
			return err
		}, "/ecosystem", control.FieldTooLong},
		{"uppercase severity", func() error {
			_, err := control.NormalizeBaselineFindingQuery(control.BaselineFindingQuery{Severity: "CRITICAL"})
			return err
		}, "/severity", control.FieldInvalidFormat},
		{"uppercase status", func() error {
			_, err := control.NormalizeBaselineFindingQuery(control.BaselineFindingQuery{Status: "FAILED"})
			return err
		}, "/status", control.FieldInvalidFormat},
		{"finding search that is long only with its padding", func() error {
			_, err := control.NormalizeBaselineFindingQuery(control.BaselineFindingQuery{Q: long + " "})
			return err
		}, "/q", control.FieldTooLong},
	} {
		var validation control.ValidationError
		if err := tc.check(); !errors.As(err, &validation) || len(validation.Fields) != 1 || validation.Fields[0].Path != tc.path || validation.Fields[0].Code != tc.code {
			t.Fatalf("%s: expected %s on %s, got %v", tc.name, tc.code, tc.path, err)
		}
	}
	// Padding around a search term is still trimmed when the value is within limits.
	query, err := control.NormalizeDependencyQuery(control.DependencyQuery{Q: " spring ", Ecosystem: " Maven "})
	if err != nil || query.Q != "spring" || query.Ecosystem != "maven" {
		t.Fatalf("%#v %v", query, err)
	}
}

func TestAssessSeverities(t *testing.T) {
	for _, tc := range []struct {
		name       string
		severities []string
		want       string
	}{
		{"none", nil, ""},
		{"unknown only", []string{"bogus", ""}, "unknown"},
		{"unknown below low", []string{"bogus", "low"}, "low"},
		{"worst of several", []string{"low", "medium", "high"}, "high"},
	} {
		dep := control.Dependency{}
		for _, severity := range tc.severities {
			dep.Vulnerabilities = append(dep.Vulnerabilities, control.DependencyVulnerability{ID: severity + "x", Severity: severity})
		}
		dep.Assess()
		if dep.MaxSeverity != tc.want {
			t.Fatalf("%s: %q, want %q", tc.name, dep.MaxSeverity, tc.want)
		}
	}
}

func TestInventoryPagingBounds(t *testing.T) {
	ptr := func(n int) *int { return &n }
	for _, tc := range []struct {
		limit, offset *int
		wantL, wantO  int
		wantPath      string
	}{
		{nil, nil, 100, 0, ""},
		{ptr(1), ptr(0), 1, 0, ""},
		{ptr(500), ptr(30), 500, 30, ""},
		{ptr(0), nil, 0, 0, "/limit"},
		{ptr(501), nil, 0, 0, "/limit"},
		{nil, ptr(-1), 0, 0, "/offset"},
	} {
		limit, offset, err := control.InventoryPaging(tc.limit, tc.offset)
		if tc.wantPath == "" {
			if err != nil || limit != tc.wantL || offset != tc.wantO {
				t.Fatalf("%v %v: got %d %d %v", tc.limit, tc.offset, limit, offset, err)
			}
			continue
		}
		var validation control.ValidationError
		if !errors.As(err, &validation) || validation.Fields[0].Path != tc.wantPath || validation.Fields[0].Code != control.FieldOutOfRange {
			t.Fatalf("%v %v: expected out_of_range on %s, got %v", tc.limit, tc.offset, tc.wantPath, err)
		}
	}
}

func TestBaselineFindingAgentDisplayName(t *testing.T) {
	for _, tc := range []struct {
		finding control.BaselineFinding
		want    string
	}{
		{control.BaselineFinding{AgentID: "agt_1", AgentHostname: "host", AgentAlias: "alias"}, "alias"},
		{control.BaselineFinding{AgentID: "agt_1", AgentHostname: "host"}, "host"},
		{control.BaselineFinding{AgentID: "agt_1"}, "agt_1"},
	} {
		if got := tc.finding.AgentDisplayName(); got != tc.want {
			t.Fatalf("%#v: %q, want %q", tc.finding, got, tc.want)
		}
	}
}
