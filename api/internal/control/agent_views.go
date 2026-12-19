package control

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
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
	return versionStatus(VersionKey(version), VersionKey(minimum))
}

func versionStatus(have string, want string) string {
	switch {
	case have == "" || want == "":
		return VersionUnknown
	case have < want:
		return VersionOutdated
	}
	return VersionCurrent
}

// VersionKey encodes a semantic version so that comparing keys byte by byte
// orders versions by semver precedence, build metadata ignored; it is empty
// for anything that is not a semantic version. Stores keep it beside the
// version, so the database classifies agents against the minimum with a
// plain comparison under the C collation, exactly as Go does.
//
// A number is the count of its length's digits, its length and its digits,
// so longer numbers sort higher and any length fits. A release ends in "~",
// above a pre-release's "-"; pre-release identifiers are numeric ("#"),
// below alphanumeric ("$", ended by "!"), and "!" ends the list, below
// either, so a shorter list of equal identifiers sorts lower.
func VersionKey(version string) string {
	v, ok := parseSemver(version)
	if !ok {
		return ""
	}
	var key strings.Builder
	for _, number := range v.core {
		writeNumber(&key, number)
	}
	if len(v.prerelease) == 0 {
		key.WriteByte('~')
		return key.String()
	}
	key.WriteByte('-')
	for _, identifier := range v.prerelease {
		if isDigits(identifier) {
			key.WriteByte('#')
			writeNumber(&key, identifier)
		} else {
			key.WriteString("$" + identifier + "!")
		}
	}
	key.WriteByte('!')
	return key.String()
}

func writeNumber(key *strings.Builder, digits string) {
	length := strconv.Itoa(len(digits))
	key.WriteString(strconv.Itoa(len(length)) + length + digits)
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

// AgentStatusGroup counts the agents of one application and environment
// with one status: "offline" for an agent whose connectivity is offline, the
// normalized report otherwise. LastSeenAt is the group's newest heartbeat.
type AgentStatusGroup struct {
	ApplicationID string
	EnvironmentID string
	Status        string
	Agents        int
	LastSeenAt    time.Time
}

// AgentStatus is the status an agent is grouped by.
func AgentStatus(reported string, connectivity string) string {
	if connectivity == AgentOffline {
		return AgentOffline
	}
	return NormalizedStatus(reported)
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

// Page reads agents the way the database does. The members of the query that
// do not derive from assignments narrow the agents first; each agent left is
// resolved, and one whose assignment is inconsistent fails the read whatever
// page it would be on; the policy statuses filter the views that resolve.
// Views are ordered online first, then by sort key and id, and cut to the
// page.
func (f AgentFleet) Page(agents []Agent, current Assignments, query AgentQuery) (AgentPage, error) {
	term := AgentSearchTerm(query.Search)
	matches := make([]AgentView, 0, len(agents))
	for _, agent := range agents {
		agent.Effective, agent.RuntimeState = nil, agent.RuntimeState.Clone()
		view := f.View(agent)
		switch {
		case !query.Scope.Matches(view.ApplicationID, query.ApplicationID),
			query.EnvironmentID != "" && view.EnvironmentID != query.EnvironmentID,
			!query.IncludeIgnored && !view.IgnoredAt.IsZero(),
			term != "" && !strings.Contains(AgentSearchKey(agent), term),
			query.Connectivity != "" && view.Connectivity != query.Connectivity,
			len(query.VersionStatuses) > 0 && !slices.Contains(query.VersionStatuses, view.VersionStatus):
			continue
		}
		effective, err := current.Resolve(agent.ID, agent.ApplicationID, agent.EnvironmentID)
		if err != nil {
			return AgentPage{}, err
		}
		view.Effective = effective
		view.PolicyStatus = agentPolicyStatus(view.Agent)
		if len(query.PolicyStatuses) == 0 || slices.Contains(query.PolicyStatuses, view.PolicyStatus) {
			matches = append(matches, view)
		}
	}
	slices.SortFunc(matches, func(x, y AgentView) int {
		return cmp.Or(
			cmp.Compare(connectivityRank(x.Connectivity), connectivityRank(y.Connectivity)),
			cmp.Compare(AgentSortKey(x.Agent), AgentSortKey(y.Agent)),
			cmp.Compare(x.ID, y.ID),
		)
	})
	page := AgentPage{Items: matches, Total: len(matches)}
	page.Items = page.Items[min(query.Offset, len(matches)):]
	if query.Limit > 0 && len(page.Items) > query.Limit {
		page.Items = page.Items[:query.Limit]
	}
	return page, nil
}

func connectivityRank(connectivity string) int {
	if connectivity == AgentOnline {
		return 0
	}
	return 1
}

// AgentSearchTerm is a search as stores match it: trimmed and case-folded.
func AgentSearchTerm(search string) string {
	return foldCase(strings.TrimSpace(search))
}

// AgentSearchKey is the text a search term must occur in: the agent's
// hostname, alias and id, case-folded and joined by newlines. Stores write it
// with the agent, so the database matches the same text Go would, whatever
// its locale.
func AgentSearchKey(agent Agent) string {
	return foldCase(agent.Hostname + "\n" + agent.Alias + "\n" + agent.ID)
}

// foldCase folds by Go's Unicode rules through the upper case, so letters
// with more than one lower case form, as the final sigma, match each other.
func foldCase(text string) string {
	return strings.ToLower(strings.ToUpper(text))
}

// AgentSortKey orders agent views by display name: the display name
// lower-cased by Go's Unicode rules, compared byte by byte.
func AgentSortKey(agent Agent) string {
	return strings.ToLower(agent.DisplayName())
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

// Normalized is the patch as stores apply it: the alias trimmed.
func (p AgentPatch) Normalized() AgentPatch {
	if p.Alias != nil {
		alias := strings.TrimSpace(*p.Alias)
		p.Alias = &alias
	}
	return p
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

func isDigits(value string) bool {
	return value != "" && strings.Trim(value, "0123456789") == ""
}
