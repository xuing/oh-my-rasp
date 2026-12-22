package control

import (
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

	PolicyInSync      = "in_sync"
	PolicyDrift       = "drift"
	PolicyNotReported = "not_reported"
	PolicyRefused     = "refused"
	PolicyUnassigned  = "unassigned"
)

// AgentView is an agent as the console shows it, with the states derived
// from its last report.
type AgentView struct {
	Agent
	Connectivity  string
	VersionStatus string
	PolicyStatus  string
	// Installed is the policy the agent's daemon last reported as installed,
	// nil when it has reported none. Its name is empty when the reported id
	// names no policy the agent's application can run.
	Installed *PolicyRef
}

// AgentFleet is what agent views are derived from besides the agents: the
// clock, the offline threshold and the system's minimum agent version.
type AgentFleet struct {
	Now            time.Time
	OfflineTTL     time.Duration
	MinimumVersion string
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
	// ExpectedRevision is the revision the edit was prepared against.
	ExpectedRevision int64
	Alias            *string
	Ignored          *bool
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
