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

// The version key orders versions by semver precedence: the chain from
// semver.org, numbers of growing length, and build metadata ignored.
func TestVersionKeyOrdersBySemverPrecedence(t *testing.T) {
	chain := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",
		"1.0.0", "1.9.0", "1.10.0", "1.100.0", "2.0.0-0", "2.0.0-9", "2.0.0-10", "2.0.0-A", "2.0.0-a", "2.0.0-a.0", "2.0.0-a-", "2.0.0", "10.0.0", "1234567890123.0.0"}
	for i := 1; i < len(chain); i++ {
		if lower, higher := VersionKey(chain[i-1]), VersionKey(chain[i]); lower == "" || !(lower < higher) {
			t.Fatalf("%s (%q) must sort below %s (%q)", chain[i-1], lower, chain[i], higher)
		}
	}
	if VersionKey("1.2.3+build.7") != VersionKey("1.2.3") || VersionKey("1.2.3-rc.1+x") != VersionKey("1.2.3-rc.1") {
		t.Fatal("build metadata must not change the key")
	}
	if VersionKey("1.2.3") != "111112113~" {
		t.Fatalf("the key of 1.2.3 is %q", VersionKey("1.2.3"))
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
