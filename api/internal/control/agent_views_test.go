package control

import (
	"testing"
	"time"
)

func TestAgentVersionStatusComparesOnlySemanticVersions(t *testing.T) {
	for _, tc := range []struct {
		version, minimum, want string
	}{
		{"1.2.3", "1.2.3", VersionCurrent},
		{"1.10.0", "1.9.9", VersionCurrent},
		{"1.2.3", "1.10.0", VersionOutdated},
		{"2.0.0-rc.1", "2.0.0", VersionOutdated},
		{"2.0.0-rc.11", "2.0.0-rc.2", VersionCurrent},
		{"2.0.0-alpha", "2.0.0-1", VersionCurrent},
		{"2.0.0+build.7", "2.0.0", VersionCurrent},
		{"99999999999999999999.0.0", "1.0.0", VersionCurrent},
		{"v1.2.3", "1.0.0", VersionUnknown},
		{"1.2", "1.0.0", VersionUnknown},
		{"nightly", "1.0.0", VersionUnknown},
		{"01.2.3", "1.0.0", VersionUnknown},
		{"1.2.3", "", VersionUnknown},
	} {
		if got := AgentVersionStatus(tc.version, tc.minimum); got != tc.want {
			t.Fatalf("AgentVersionStatus(%q, %q) = %s, want %s", tc.version, tc.minimum, got, tc.want)
		}
	}
}

func TestAgentConnectivityFollowsHeartbeatsAndReports(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		reported string
		age      time.Duration
		want     string
	}{
		{"online", time.Second, AgentOnline},
		{"degraded", time.Second, AgentOnline},
		{"offline", time.Second, AgentOffline},
		{"online", 2 * time.Minute, AgentOffline},
	} {
		if got := AgentConnectivity(tc.reported, now.Add(-tc.age), now, 90*time.Second); got != tc.want {
			t.Fatalf("%s %s ago: %s, want %s", tc.reported, tc.age, got, tc.want)
		}
	}
}

func TestCheckReportedStatusKeepsTheReportAsSent(t *testing.T) {
	for input, want := range map[string]string{"": "online", " Degraded ": " Degraded ", "disabled": "disabled", "ONLINE": "ONLINE", "\voffline\v": "\voffline\v"} {
		if got, err := CheckReportedStatus(input); err != nil || got != want {
			t.Fatalf("%q: %q, %v", input, got, err)
		}
	}
	for _, refused := range []string{"asleep", "vofflinev", "onl\u0130ne", "\u00a0online", "  "} {
		if _, err := CheckReportedStatus(refused); err == nil {
			t.Fatalf("%q was accepted", refused)
		}
	}
	now := time.Now()
	if got := AgentConnectivity(" OFFLINE\t", now, now, time.Minute); got != AgentOffline {
		t.Fatalf("a padded offline report derives %s", got)
	}
}
