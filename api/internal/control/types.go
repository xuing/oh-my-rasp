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
	RoleAgent            Role = "agent"
)

type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type User struct {
	AllowedApplicationIDs tenancy.Scope `json:"allowed_application_ids,omitempty"`
	ID                    string        `json:"id"`
	Email                 string        `json:"email"`
	Name                  string        `json:"name"`
	PasswordHash          string        `json:"-"`
	Roles                 []Role        `json:"roles"`
	CreatedAt             time.Time     `json:"created_at"`
	UpdatedAt             time.Time     `json:"updated_at"`
	DisabledAt            *time.Time    `json:"disabled_at,omitempty"`
	LastLoginAt           *time.Time    `json:"last_login_at,omitempty"`
}

// EntitlementScope is the set of applications the user may see; nil is every
// application. Administrators always see every application.
func (u User) EntitlementScope() tenancy.Scope {
	if slices.Contains(u.Roles, RoleAdmin) {
		return nil
	}
	return u.AllowedApplicationIDs
}

// EventManagerRoles are the roles that may move events to the recycle bin,
// restore them and purge them (events:manage).
var EventManagerRoles = []Role{RoleAdmin, RoleSecurityEngineer}

// CanManageEvents reports whether the user holds a role in EventManagerRoles.
func (u User) CanManageEvents() bool {
	return slices.ContainsFunc(u.Roles, func(role Role) bool { return slices.Contains(EventManagerRoles, role) })
}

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
// minted it; the memory store also keeps it, to authenticate agents.
type Application struct {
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
// object and no report are the same state in every store.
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

type PolicyAlgorithm struct {
	Hook       string   `json:"hook"`
	Algorithms []string `json:"algorithms"`
}

type PolicyAlgorithmCatalog struct {
	Items []PolicyAlgorithm `json:"items"`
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
	OccurredAt    time.Time      `json:"occurred_at"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	// ReportedSeverity is the severity exactly as the agent reported it. Only
	// the ingest edge sets it, which keeps it apart from attributes, which a
	// producer controls; empty on events stored before it was kept, which
	// read as their Severity.
	ReportedSeverity string        `json:"-"`
	DeletedAt        *time.Time    `json:"deleted_at,omitempty"`
	DeletedBy        *EventDeleter `json:"-"`
	// PurgedAt marks a purged event, kept as a tombstone so a replayed batch
	// cannot recreate it. Stores never return purged events.
	PurgedAt *time.Time `json:"-"`
	// Agent is filled by browsing reads; nil when the agent no longer exists.
	Agent *EventAgent `json:"-"`
}

// ProjectedEvent is one accepted copy of an event as analytics holds it. The
// generation identifies the copy: it is assigned once, when the event is
// accepted, and a replay accepted later is a new generation.
type ProjectedEvent struct {
	SecurityEvent
	Generation int64
}

// EventRetraction withdraws one generation of a purged event from analytics.
// It holds the analytics key of the copy, which a purge never clears.
type EventRetraction struct {
	Generation    int64
	ID            string
	Type          string
	ApplicationID string
	EnvironmentID string
	OccurredAt    time.Time
}

// EventAnalyticsBacklog is the analytics work a store still owes: events not
// projected yet, purged events whose retraction analytics has not
// acknowledged, and of each the rows quarantined after their writes failed
// alone again and again.
type EventAnalyticsBacklog struct {
	Unprojected            int
	QuarantinedProjections int
	OutstandingRetractions int
	QuarantinedRetractions int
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

// BaselineFindingQuery filters findings; the caller's applications come from
// the context (tenancy.FromContext).
type BaselineFindingQuery struct {
	ApplicationID string
	EnvironmentID string
	Severity      string
	Status        string
	// Q matches the title, check id or resource, ignoring case.
	Q      string
	Limit  int
	Offset int
}

type BaselineFindingPage struct {
	Items []BaselineFinding
	Total int
}

type AuditLog struct {
	ID        string         `json:"id"`
	ActorID   string         `json:"actor_id"`
	Action    string         `json:"action"`
	Resource  string         `json:"resource"`
	Details   map[string]any `json:"details,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

type SystemSetting struct {
	Key       string         `json:"key"`
	Value     map[string]any `json:"value"`
	UpdatedBy string         `json:"updated_by,omitempty"`
	UpdatedAt time.Time      `json:"updated_at"`
}

type ApplicationSetting struct {
	ApplicationID string         `json:"application_id"`
	EnvironmentID string         `json:"environment_id,omitempty"`
	Key           string         `json:"key"`
	Value         map[string]any `json:"value"`
	// Inherited names the members of Value an environment's setting takes from the application's
	// instead of its own row. It is read-only metadata for the console: it is never stored, and
	// ApplicationConfig (what the hosts download) carries Value alone.
	Inherited []string  `json:"inherited,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ApplicationConfig struct {
	Allowlist                     map[string]any `json:"allowlist"`
	Hardening                     map[string]any `json:"hardening"`
	DecisionModel                 map[string]any `json:"decision_model,omitempty"`
	AlertDelivery                 map[string]any `json:"alert_delivery"`
	DependencyVulnerabilityPolicy map[string]any `json:"dependency_vulnerability_policy"`
}

type MaintenanceCleanupRequest struct {
	ApplicationID           string    `json:"application_id,omitempty"`
	Before                  time.Time `json:"before"`
	DryRun                  bool      `json:"dry_run"`
	IncludeEvents           bool      `json:"include_events"`
	IncludeDependencies     bool      `json:"include_dependencies"`
	IncludeBaselineFindings bool      `json:"include_baseline_findings"`
	IncludeAlertDeliveries  bool      `json:"include_alert_deliveries"`
	Confirmation            string    `json:"confirmation,omitempty"`
}

type MaintenanceCleanupReport struct {
	ApplicationID string         `json:"application_id,omitempty"`
	Before        time.Time      `json:"before"`
	DryRun        bool           `json:"dry_run"`
	Counts        map[string]int `json:"counts"`
}

type AlertRule struct {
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
	Name        *string
	Description *string
	Enabled     *bool
	EventType   *string
	Severity    *string
	Condition   *string
	Target      *string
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
	// DispatchingAt is when the claiming worker began the send; a delivery in
	// flight under a live lease can no longer be cancelled.
	DispatchingAt *time.Time `json:"-"`
	// RuleApplicationID is the application of the rule that queued the
	// delivery, as it was then: "" for an organization-wide rule, and for a
	// delivery recorded before owners were kept, which counts as one.
	RuleApplicationID string `json:"-"`
	// RuleActivation is the rule's activation when it queued the delivery.
	RuleActivation int64 `json:"-"`
	// LastErrorSanitized is set when the delivery worker of this version
	// worded LastError, naming the target by scheme and host only. An error
	// recorded by an earlier version, unset here, can hold the whole URL.
	LastErrorSanitized bool `json:"-"`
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
}
