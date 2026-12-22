package control

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type Role string

const (
	RoleAdmin            Role = "admin"
	RoleSecurityEngineer Role = "security_engineer"
	RoleViewer           Role = "viewer"
)

type User struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision     int64         `json:"revision"`
	Applications tenancy.Scope `json:"applications"`
	ID           string        `json:"id"`
	Email        string        `json:"email"`
	Name         string        `json:"name"`
	PasswordHash string        `json:"-"`
	Roles        []Role        `json:"roles"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	DisabledAt   *time.Time    `json:"disabled_at,omitempty"`
	LastLoginAt  *time.Time    `json:"last_login_at,omitempty"`
}

// EntitlementScope is the set of applications the user may see.
// Administrators always see every application.
func (u User) EntitlementScope() tenancy.Scope {
	if slices.Contains(u.Roles, RoleAdmin) {
		return tenancy.All()
	}
	return u.Applications
}

// EventManagerRoles are the roles that may move events to the recycle bin,
// restore them and purge them (events:manage).
var EventManagerRoles = []Role{RoleAdmin, RoleSecurityEngineer}

type UserQuery struct {
	Search string `json:"search,omitempty"`
	Role   string `json:"role,omitempty"`
	Status string `json:"status,omitempty"`
}

type Session struct {
	Token     string    `json:"token"`
	UserID    string    `json:"user_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Application is an application and, on reads, its environments and fleet
// counts. Secret holds the plaintext only in the answer to the request that
// minted it.
type Application struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision      int64         `json:"revision"`
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Description   string        `json:"description"`
	Secret        string        `json:"secret,omitempty"`
	SecretPreview string        `json:"secret_preview,omitempty"`
	SecretVersion int64         `json:"secret_version"`
	CreatedAt     time.Time     `json:"created_at"`
	Environments  []Environment `json:"environments"`
	Fleet         FleetCounts   `json:"fleet"`
}

type Environment struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision      int64     `json:"revision"`
	ID            string    `json:"id"`
	ApplicationID string    `json:"application_id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"`
	CreatedAt     time.Time `json:"created_at"`
}

type AgentRuntimeState struct {
	Mode                   string `json:"mode,omitempty"`
	OutsideRequest         string `json:"outside_request,omitempty"`
	InstalledPolicyID      string `json:"installed_policy_id,omitempty"`
	InstalledPolicyVersion int    `json:"installed_policy_version,omitempty"`
	ControlWriteRefused    *bool  `json:"control_write_refused,omitempty"`
	HookMissesCount        *int   `json:"hook_misses_count,omitempty"`
	HookMissesSuppressed   *int   `json:"hook_misses_suppressed,omitempty"`
	AgentLine              string `json:"agent_line,omitempty"`
	JavaVersion            string `json:"java_version,omitempty"`
	DaemonVersion          string `json:"daemon_version,omitempty"`
}

// Normalized is the state as stored: nil when it reports nothing, so an empty
// object and no report are the same state.
func (s *AgentRuntimeState) Normalized() *AgentRuntimeState {
	if encoded, err := json.Marshal(s); s == nil || err != nil || string(encoded) == "{}" {
		return nil
	}
	return s.Clone()
}

// ParseRuntimeState reads a stored runtime state; what is not a state is none.
func ParseRuntimeState(encoded string) *AgentRuntimeState {
	var state AgentRuntimeState
	if err := json.Unmarshal([]byte(encoded), &state); err != nil {
		return nil
	}
	return state.Normalized()
}

// DefaultAgentRuntime is the runtime of an agent that registers without one.
const DefaultAgentRuntime = "java"

func (s *AgentRuntimeState) Clone() *AgentRuntimeState {
	if s == nil {
		return nil
	}
	cp := *s
	if s.ControlWriteRefused != nil {
		v := *s.ControlWriteRefused
		cp.ControlWriteRefused = &v
	}
	if s.HookMissesCount != nil {
		v := *s.HookMissesCount
		cp.HookMissesCount = &v
	}
	if s.HookMissesSuppressed != nil {
		v := *s.HookMissesSuppressed
		cp.HookMissesSuppressed = &v
	}
	return &cp
}

// Agent is an agent as stored. Status is what the daemon last reported;
// Effective is what its assignments make it run, nil for nothing.
type Agent struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision      int64              `json:"revision"`
	ID            string             `json:"id"`
	ApplicationID string             `json:"application_id"`
	EnvironmentID string             `json:"environment_id"`
	Hostname      string             `json:"hostname"`
	Alias         string             `json:"alias,omitempty"`
	Runtime       string             `json:"runtime"`
	Version       string             `json:"version"`
	Status        string             `json:"status"`
	LastSeenAt    time.Time          `json:"last_seen_at"`
	RegisteredAt  time.Time          `json:"registered_at"`
	IgnoredAt     time.Time          `json:"ignored_at,omitempty"`
	RuntimeState  *AgentRuntimeState `json:"runtime_state,omitempty"`
	Effective     *EffectivePolicy   `json:"-"`
}

type AgentBatchOperationReport struct {
	IDs   []string `json:"ids"`
	Count int      `json:"count"`
}

type Rule struct {
	Type           string                  `json:"type,omitempty"`
	OutsideRequest *bool                   `json:"outside_request,omitempty"`
	When           []declarative.Predicate `json:"when,omitempty"`
	ID             string                  `json:"id"`
	Name           string                  `json:"name"`
	Hook           string                  `json:"hook"`
	Algorithm      string                  `json:"algorithm"`
	Action         string                  `json:"action"`
	Severity       string                  `json:"severity"`
	Expression     string                  `json:"expression"`
	Tags           []string                `json:"tags"`
	Description    string                  `json:"description"`
}

// Algorithm is a detection of the agents that a policy rule can name.
type Algorithm struct {
	Hook        string
	ID          string
	Title       string
	Description string
	// Default is whether the default policy rules include it.
	Default bool
}

type SecurityEvent struct {
	ID            string         `json:"id"`
	Type          string         `json:"type"`
	ApplicationID string         `json:"application_id"`
	EnvironmentID string         `json:"environment_id"`
	AgentID       string         `json:"agent_id"`
	PolicyID      string         `json:"policy_id,omitempty"`
	PolicyVersion int            `json:"policy_version,omitempty"`
	Hook          string         `json:"hook,omitempty"`
	Algorithm     string         `json:"algorithm,omitempty"`
	Severity      string         `json:"severity"`
	Message       string         `json:"message"`
	OccurredAt    EventTime      `json:"occurred_at"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	// ReportedSeverity is the severity exactly as the agent reported it. Only
	// the ingest edge sets it, which keeps it apart from attributes, which a
	// producer controls; empty on events stored before it was kept, which
	// read as their Severity.
	ReportedSeverity string         `json:"-"`
	DeletedAt        *time.Time     `json:"deleted_at,omitempty"`
	DeletedBy        *RecordedActor `json:"-"`
	// PurgedAt marks a purged event, kept as a tombstone so a replayed batch
	// cannot recreate it. Stores never return purged events.
	PurgedAt *time.Time `json:"-"`
	// Agent is filled by browsing reads; nil when the agent no longer exists.
	Agent *EventAgent `json:"-"`
	// PolicyName is filled by browsing reads; empty when PolicyID names no
	// policy the event's application can run.
	PolicyName string `json:"-"`
}

const DefaultAgentOfflineTTL = 90 * time.Second

// Dependency is a package an application reported, observed in one
// environment (empty when the report could not be attributed to one).
// MaxSeverity and KnownExploited are computed from every vulnerability, which
// are held highest severity first.
type Dependency struct {
	ID              string                    `json:"id"`
	ApplicationID   string                    `json:"application_id"`
	EnvironmentID   string                    `json:"environment_id,omitempty"`
	AgentID         string                    `json:"agent_id"`
	Name            string                    `json:"name"`
	Version         string                    `json:"version"`
	Ecosystem       string                    `json:"ecosystem"`
	PackagePath     string                    `json:"package_path,omitempty"`
	Licenses        []string                  `json:"licenses,omitempty"`
	Vulnerabilities []DependencyVulnerability `json:"vulnerabilities,omitempty"`
	MaxSeverity     string                    `json:"max_severity,omitempty"`
	KnownExploited  bool                      `json:"known_exploited,omitempty"`
	ObservedAt      time.Time                 `json:"observed_at"`
}

type DependencyVulnerability struct {
	ID             string  `json:"id"`
	Severity       string  `json:"severity"`
	CVSS           float64 `json:"cvss,omitempty"`
	KnownExploited bool    `json:"known_exploited,omitempty"`
	FixedVersion   string  `json:"fixed_version,omitempty"`
}

// DependencyQuery is the one filter set list, summary and export share. The
// caller's applications come from the context (tenancy.FromContext).
type DependencyQuery struct {
	ApplicationID string
	EnvironmentID string
	// Q matches the package name, ignoring case.
	Q         string
	Ecosystem string
	// MinSeverity keeps dependencies whose worst vulnerability is at least
	// this severe.
	MinSeverity    string
	Vulnerable     *bool
	KnownExploited *bool
	// Limit and Offset page a list; summary and export ignore them.
	Limit  int
	Offset int
}

type DependencyPage struct {
	Items []Dependency
	Total int
}

type DependencySummary struct {
	DependencyCount     int
	VulnerableCount     int
	KnownExploitedCount int
	// BySeverity counts vulnerable dependencies by their worst severity; it
	// always holds critical, high, medium, low and unknown.
	BySeverity map[string]int
	// ByEcosystem is ordered by count, then name.
	ByEcosystem []DependencyEcosystemCount
}

type DependencyEcosystemCount struct {
	Ecosystem string
	Count     int
}

type BaselineFinding struct {
	ID            string `json:"id"`
	ApplicationID string `json:"application_id"`
	EnvironmentID string `json:"environment_id"`
	AgentID       string `json:"agent_id"`
	// AgentHostname and AgentAlias are filled when findings are listed.
	AgentHostname string         `json:"-"`
	AgentAlias    string         `json:"-"`
	CheckID       string         `json:"check_id"`
	Title         string         `json:"title"`
	Category      string         `json:"category"`
	Severity      string         `json:"severity"`
	Status        string         `json:"status"`
	Resource      string         `json:"resource"`
	Remediation   string         `json:"remediation,omitempty"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	ObservedAt    time.Time      `json:"observed_at"`
}

// AgentDisplayName is how people name the reporting agent: its alias, else
// its hostname, else its id.
func (f BaselineFinding) AgentDisplayName() string {
	return cmp.Or(f.AgentAlias, f.AgentHostname, f.AgentID)
}

// BaselineFindingQuery filters findings, for the list of them and the list of
// their checks; the caller's applications come from the context
// (tenancy.FromContext).
type BaselineFindingQuery struct {
	ApplicationID string
	EnvironmentID string
	Severity      string
	Status        string
	// CheckID keeps one check, by its exact id.
	CheckID string
	// Q matches the title, check id or resource, ignoring case.
	Q      string
	Limit  int
	Offset int
}

type BaselineFindingPage struct {
	Items []BaselineFinding
	Total int
}

// BaselineCheck is one check over the findings a query selects: how many have
// each status, and what the one observed last says of the check.
type BaselineCheck struct {
	CheckID     string
	Title       string
	Category    string
	Severity    string
	Remediation string
	Failed      int
	Warning     int
	Passed      int
	Suppressed  int
	ObservedAt  time.Time
}

type BaselineCheckPage struct {
	Items []BaselineCheck
	Total int
}

// MaintenanceCleanupRequest takes the data of the chosen classes from before
// Before out of the store: of one application, which may be deleted, or of
// every one when ApplicationID is empty. A dry run counts it and changes
// nothing; anything else must be confirmed with CleanupConfirmation.
type MaintenanceCleanupRequest struct {
	ApplicationID           string
	Before                  time.Time
	DryRun                  bool
	IncludeEvents           bool
	IncludeDependencies     bool
	IncludeBaselineFindings bool
	IncludeAlertDeliveries  bool
	Confirmation            string
}

// CleanupConfirmation is what a cleanup that changes data is confirmed with.
const CleanupConfirmation = "DELETE"

// MaintenanceCleanupReport is what a cleanup took, or a dry run would take.
type MaintenanceCleanupReport struct {
	ApplicationID string
	Before        time.Time
	DryRun        bool
	Counts        MaintenanceCleanupCounts
	Analytics     CleanupAnalytics
}

// MaintenanceCleanupCounts are disjoint counts of the rows a cleanup takes.
type MaintenanceCleanupCounts struct {
	Events           int `json:"events"`
	Dependencies     int `json:"dependencies"`
	BaselineFindings int `json:"baseline_findings"`
	// AlertDeliveries are deliveries from before the cutoff whose event
	// stays; CascadedAlertDeliveries go, whatever their age, because their
	// event does.
	AlertDeliveries         int `json:"alert_deliveries"`
	CascadedAlertDeliveries int `json:"cascaded_alert_deliveries"`
}

// CleanupAnalytics is what becomes of analytics once a cleanup commits.
type CleanupAnalytics string

const (
	// CleanupAnalyticsQueued: the reconciler takes the cleaned events, and
	// the rule overhead rollups from before the cutoff, out of analytics.
	CleanupAnalyticsQueued CleanupAnalytics = "queued"
	// CleanupAnalyticsSkipped: a dry run, or a cleanup without events.
	CleanupAnalyticsSkipped CleanupAnalytics = "skipped"
	// CleanupAnalyticsUnavailable: the store runs without analytics.
	CleanupAnalyticsUnavailable CleanupAnalytics = "unavailable"
)

// AnalyticsCleanup is what a cleanup of events takes out of analytics that
// analytics holds without a record to be rebuilt from: the rule overhead
// rollups from before Before, of ApplicationID's when it names one.
type AnalyticsCleanup struct {
	Before        time.Time
	ApplicationID string
}

type AlertRule struct {
	// Revision advances with every console edit of the resource and with nothing
	// else; an edit names the revision it was prepared against.
	Revision      int64     `json:"revision"`
	ID            string    `json:"id"`
	ApplicationID string    `json:"application_id,omitempty"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	Enabled       bool      `json:"enabled"`
	EventType     string    `json:"event_type"`
	Severity      string    `json:"severity"`
	Condition     string    `json:"condition"`
	Target        string    `json:"target"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// LastDelivery is the newest delivery the rule queued; lists and single
	// reads fill it, writes do not.
	LastDelivery *AlertRuleLastDelivery `json:"last_delivery,omitempty"`
	DeletedAt    *time.Time             `json:"-"`
	// Activation goes up by one whenever the rule stops being active (it is
	// disabled or deleted). A delivery may be sent only while the rule is in
	// the activation that queued it.
	Activation int64 `json:"-"`
	// LegacyCondition marks a rule whose condition an earlier version stored:
	// the text reads as legacy text, whatever it starts with. Only such a rule
	// has it; this version's writes clear it.
	LegacyCondition bool `json:"-"`
}

type AlertRuleLastDelivery struct {
	Status string    `json:"status"`
	At     time.Time `json:"at"`
}

// AlertRulePatch changes the members that are set; nil members stay as
// stored. Condition is the stored text, from CompileAlertConditions.
type AlertRulePatch struct {
	// ExpectedRevision is the revision the edit was prepared against.
	ExpectedRevision int64
	Name             *string
	Description      *string
	Enabled          *bool
	EventType        *string
	Severity         *string
	Condition        *string
	Target           *string
}

type AlertRuleQuery struct {
	tenancy.Scope `json:"-"`
	ApplicationID string `json:"application_id,omitempty"`
}

type AlertDelivery struct {
	ID            string     `json:"id"`
	ApplicationID string     `json:"application_id,omitempty"`
	AlertRuleID   string     `json:"alert_rule_id"`
	AlertRuleName string     `json:"alert_rule_name"`
	EventID       string     `json:"event_id"`
	EventType     string     `json:"event_type"`
	Severity      string     `json:"severity"`
	Target        string     `json:"target"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	DeliveredAt   *time.Time `json:"delivered_at,omitempty"`
	ClaimedBy     string     `json:"-"`
	LeaseUntil    *time.Time `json:"-"`
	NextAttemptAt *time.Time `json:"-"`
	// RuleApplicationID is the application of the rule that queued the
	// delivery, as it was then: "" for an installation-wide rule, and for a
	// delivery recorded before owners were kept, which counts as one.
	RuleApplicationID string `json:"-"`
	// RuleActivation is the rule's activation when it queued the delivery.
	RuleActivation int64 `json:"-"`
	// LastErrorSanitized is set when the delivery worker of this version
	// worded LastError, naming the target by scheme and host only. An error
	// recorded by an earlier version, unset here, can hold the whole URL.
	LastErrorSanitized bool `json:"-"`
	// ApplicationName and Event are filled when deliveries are listed.
	ApplicationName string             `json:"-"`
	Event           AlertDeliveryEvent `json:"-"`
}

// AlertDeliveryEvent is what a list of deliveries says of the event each is
// about.
type AlertDeliveryEvent struct {
	Message    string
	Severity   string
	OccurredAt EventTime
	Hook       string
	Algorithm  string
}

// AlertDispatch is one send of one delivery: Token fences its completion, and
// is never used for another; Lease is how long, from the moment the store
// commits the dispatch, the send has to end and be recorded before another
// dispatch may take the delivery over; MaxAttempts is how many sends a
// delivery gets in all.
type AlertDispatch struct {
	Token       string
	Lease       time.Duration
	MaxAttempts int
}

// AlertDeliveryQuery lists deliveries newest first. After, when set, resumes
// after the delivery at that position; Limit 0 returns everything.
type AlertDeliveryQuery struct {
	tenancy.Scope `json:"-"`
	ApplicationID string `json:"application_id,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	Status        string `json:"status,omitempty"`
	After         *AlertDeliveryPosition
	Limit         int
}

// AlertDeliveryPosition is where a page of deliveries ended.
type AlertDeliveryPosition struct {
	CreatedAt time.Time
	ID        string
}

type RateLimitDecision struct {
	Allowed    bool          `json:"allowed"`
	Limit      int64         `json:"limit"`
	Remaining  int64         `json:"remaining"`
	RetryAfter time.Duration `json:"retry_after"`
}

type EventBatchIngestResult struct {
	Accepted     int `json:"accepted"`
	Deduplicated int `json:"deduplicated"`
}

type RuleOverheadSample struct {
	BucketStart   time.Time `json:"bucket_start,omitempty"`
	ApplicationID string    `json:"application_id"`
	EnvironmentID string    `json:"environment_id"`
	PolicyID      string    `json:"policy_id,omitempty"`
	PolicyVersion uint32    `json:"policy_version,omitempty"`
	RuleID        string    `json:"rule_id"`
	Hook          string    `json:"hook"`
	Executions    uint64    `json:"executions"`
	Blocked       uint64    `json:"blocked"`
	TotalNS       uint64    `json:"total_ns"`
	MaxNS         uint64    `json:"max_ns"`
}

type RuleTestResult struct {
	Matched    bool   `json:"matched"`
	Action     string `json:"action"`
	Algorithm  string `json:"algorithm"`
	Confidence int    `json:"confidence"`
	// Checks are what the rule asks of the event, in order; it matches when
	// every one does.
	Checks []RuleCheck `json:"checks"`
}

// RuleCheck is one thing a rule asks of an event. Path points at the member
// of the rule that asks it, and Actual is what the event holds there, empty
// when it holds nothing.
type RuleCheck struct {
	Path     string `json:"path"`
	Expected string `json:"expected"`
	Actual   string `json:"actual,omitempty"`
	Matched  bool   `json:"matched"`
}
