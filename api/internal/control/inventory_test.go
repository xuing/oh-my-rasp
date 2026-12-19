package control_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestNormalizeDependencyRanksEveryVulnerabilityNotTheReportedOrder(t *testing.T) {
	dep := control.NormalizeDependency(control.Dependency{
		Name: " lib ", Ecosystem: " Maven ",
		Vulnerabilities: []control.DependencyVulnerability{
			{ID: "B", Severity: "LOW"},
			{ID: "C", Severity: "high", CVSS: 7.5},
			{ID: "A", Severity: "critical", CVSS: 9.800000190734863, KnownExploited: true},
			{ID: "D", Severity: "high", CVSS: 7.5},
			{ID: "E", Severity: "high", CVSS: 12},
			{ID: "A", Severity: "critical", CVSS: 9.8},
			{ID: "", Severity: ""},
		},
	})
	var order []string
	for _, vulnerability := range dep.Vulnerabilities {
		order = append(order, vulnerability.ID)
	}
	// Severity first, then CVSS, then id; a score outside 0..10 is no score;
	// the duplicate of A collapses.
	if want := []string{"A", "C", "D", "E", "B"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	if dep.Vulnerabilities[0].CVSS != 9.8 || dep.Vulnerabilities[3].CVSS != 0 {
		t.Fatalf("scores: %#v", dep.Vulnerabilities)
	}
	if dep.Name != "lib" || dep.Ecosystem != "maven" || dep.MaxSeverity != "critical" || !dep.KnownExploited || dep.SeverityRank() != 5 || dep.MaxCVSS() != 9.8 {
		t.Fatalf("dependency: %#v", dep)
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
