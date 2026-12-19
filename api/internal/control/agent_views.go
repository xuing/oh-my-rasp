package control

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Connectivity, version and policy states of an agent view.
const (
	AgentOnline  = "online"
	AgentOffline = "offline"

	VersionCurrent  = "current"
	VersionOutdated = "outdated"
	VersionUnknown  = "unknown"

	PolicyInSync     = "in_sync"
	PolicyDrift      = "drift"
	PolicyRefused    = "refused"
	PolicyUnknown    = "unknown"
	PolicyUnassigned = "unassigned"
)

// AgentView is an agent as the console shows it, with the states derived
// from its last report.
type AgentView struct {
	Agent
	Connectivity  string
	VersionStatus string
	PolicyStatus  string
}

// AgentFleet is what agent views are derived from besides the agents: the
// clock, the offline threshold and the system's minimum agent version.
type AgentFleet struct {
	Now            time.Time
	OfflineTTL     time.Duration
	MinimumVersion string
}

// AgentMinimumVersionKey is the system setting agent versions are compared with.
const AgentMinimumVersionKey = "agent.minimum_version"

// MinimumAgentVersion reads the version out of the minimum version setting.
func MinimumAgentVersion(setting SystemSetting) string {
	version, _ := setting.Value["version"].(string)
	return version
}

// View derives an agent's view. The agent's effective policy is resolved.
func (f AgentFleet) View(agent Agent) AgentView {
	return AgentView{
		Agent:         agent,
		Connectivity:  AgentConnectivity(agent.Status, agent.LastSeenAt, f.Now, f.OfflineTTL),
		VersionStatus: AgentVersionStatus(agent.Version, f.MinimumVersion),
		PolicyStatus:  agentPolicyStatus(agent),
	}
}

// AgentConnectivity is online while heartbeats arrive within the offline
// threshold, unless the daemon reported that it went offline.
func AgentConnectivity(reported string, lastSeenAt time.Time, now time.Time, offlineTTL time.Duration) string {
	if offlineTTL <= 0 {
		offlineTTL = DefaultAgentOfflineTTL
	}
	if NormalizedStatus(reported) == "offline" || lastSeenAt.IsZero() || lastSeenAt.Before(now.Add(-offlineTTL)) {
		return AgentOffline
	}
	return AgentOnline
}

// AgentVersionStatus compares an agent version with the minimum. Either side
// that is unset or not a semantic version makes the answer unknown: such
// versions are never compared.
func AgentVersionStatus(version string, minimum string) string {
	have, ok := parseSemver(version)
	want, wantOK := parseSemver(minimum)
	switch {
	case !ok || !wantOK:
		return VersionUnknown
	case have.compare(want) < 0:
		return VersionOutdated
	}
	return VersionCurrent
}

func agentPolicyStatus(agent Agent) string {
	state := agent.RuntimeState
	switch {
	case agent.Effective == nil:
		return PolicyUnassigned
	case state != nil && state.ControlWriteRefused != nil && *state.ControlWriteRefused:
		return PolicyRefused
	case state == nil:
		return PolicyUnknown
	case state.InstalledPolicyID == agent.Effective.PolicyID && state.InstalledPolicyVersion == agent.Effective.Version:
		return PolicyInSync
	}
	return PolicyDrift
}

// reportedStatuses are the statuses a heartbeat may report.
var reportedStatuses = []string{"online", "offline", "degraded", "disabled"}

// ErrReportedStatus refuses a heartbeat status outside reportedStatuses.
var ErrReportedStatus = InvalidField("/status", FieldInvalidFormat, "must be online, offline, degraded or disabled")

// NormalizedStatus is what a reported status means: surrounding ASCII
// whitespace removed and ASCII letters folded to lower case, nothing else, so
// the database derives the same meaning whatever its locale. The report
// itself is kept as sent, so whatever derives a state from it goes through
// here or its SQL twin in the postgres store.
func NormalizedStatus(reported string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, strings.Trim(reported, " \t\r\n\f\v"))
}

// CheckReportedStatus accepts a heartbeat's status when it means one of the
// statuses agents report, and returns it as sent. An empty one reports
// online and is recorded as online, as it always was.
func CheckReportedStatus(status string) (string, error) {
	if status == "" {
		return "online", nil
	}
	if !slices.Contains(reportedStatuses, NormalizedStatus(status)) {
		return "", ErrReportedStatus
	}
	return status, nil
}

// AgentQuery selects agent views. Limit 0 returns every match.
type AgentQuery struct {
	tenancy.Scope
	ApplicationID   string
	EnvironmentID   string
	Connectivity    string
	VersionStatuses []string
	PolicyStatuses  []string
	IncludeIgnored  bool
	Search          string
	Limit           int
	Offset          int
}

// AgentPage is one page of matching agent views and how many match in all.
type AgentPage struct {
	Items []AgentView
	Total int
}

// PageAgents filters views by every member of the query, orders them online
// first and then by display name, and cuts the page. Stores may narrow the
// views they load by the same members first.
func PageAgents(views []AgentView, query AgentQuery) AgentPage {
	search := strings.ToLower(strings.TrimSpace(query.Search))
	matches := make([]AgentView, 0, len(views))
	for _, view := range views {
		switch {
		case !query.Scope.Matches(view.ApplicationID, query.ApplicationID),
			query.EnvironmentID != "" && view.EnvironmentID != query.EnvironmentID,
			!query.IncludeIgnored && !view.IgnoredAt.IsZero(),
			query.Connectivity != "" && view.Connectivity != query.Connectivity,
			len(query.VersionStatuses) > 0 && !slices.Contains(query.VersionStatuses, view.VersionStatus),
			len(query.PolicyStatuses) > 0 && !slices.Contains(query.PolicyStatuses, view.PolicyStatus),
			search != "" && !agentMatches(view.Agent, search):
			continue
		}
		matches = append(matches, view)
	}
	slices.SortFunc(matches, func(x, y AgentView) int {
		return cmp.Or(
			cmp.Compare(connectivityRank(x.Connectivity), connectivityRank(y.Connectivity)),
			cmp.Compare(strings.ToLower(x.DisplayName()), strings.ToLower(y.DisplayName())),
			cmp.Compare(x.ID, y.ID),
		)
	})
	page := AgentPage{Items: matches, Total: len(matches)}
	page.Items = page.Items[min(query.Offset, len(matches)):]
	if query.Limit > 0 && len(page.Items) > query.Limit {
		page.Items = page.Items[:query.Limit]
	}
	return page
}

func connectivityRank(connectivity string) int {
	if connectivity == AgentOnline {
		return 0
	}
	return 1
}

func agentMatches(agent Agent, search string) bool {
	for _, value := range []string{agent.Hostname, agent.Alias, agent.ID} {
		if strings.Contains(strings.ToLower(value), search) {
			return true
		}
	}
	return false
}

// DisplayName is the alias when set, else the hostname.
func (a Agent) DisplayName() string {
	if a.Alias != "" {
		return a.Alias
	}
	return a.Hostname
}

// AgentPatch changes the members that are set. An empty alias removes it.
type AgentPatch struct {
	Alias   *string
	Ignored *bool
}

// semverPattern is the grammar of semver.org 2.0.0.
var semverPattern = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)` +
	`(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
	`(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)

type semver struct {
	core       [3]string
	prerelease []string
}

func parseSemver(value string) (semver, bool) {
	match := semverPattern.FindStringSubmatch(value)
	if match == nil {
		return semver{}, false
	}
	parsed := semver{core: [3]string{match[1], match[2], match[3]}}
	if match[4] != "" {
		parsed.prerelease = strings.Split(match[4], ".")
	}
	return parsed, true
}

// compare orders versions by semver precedence. Numeric parts have no leading
// zeros, so comparing their length and then their text orders them without
// overflow.
func (v semver) compare(other semver) int {
	for i := range v.core {
		if c := compareNumeric(v.core[i], other.core[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.prerelease) == 0 && len(other.prerelease) == 0:
		return 0
	case len(v.prerelease) == 0:
		return 1
	case len(other.prerelease) == 0:
		return -1
	}
	for i := range min(len(v.prerelease), len(other.prerelease)) {
		x, y := v.prerelease[i], other.prerelease[i]
		xNumeric, yNumeric := isDigits(x), isDigits(y)
		var c int
		switch {
		case xNumeric && yNumeric:
			c = compareNumeric(x, y)
		case xNumeric:
			c = -1
		case yNumeric:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(v.prerelease), len(other.prerelease))
}

func compareNumeric(x string, y string) int {
	return cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y))
}

func isDigits(value string) bool {
	return value != "" && strings.Trim(value, "0123456789") == ""
}
