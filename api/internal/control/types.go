package control

import (
	"github.com/ohmyrasp/control-plane/internal/declarative"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"time"
)

type Role string

const (
	RoleAdmin            Role = "admin"
	RoleSecurityEngineer Role = "security_engineer"
	RoleViewer           Role = "viewer"
	RoleAgent            Role = "agent"
)

type Organization struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	PolicyID      string `json:"policy_id,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`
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

type Application struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	Secret         string    `json:"secret,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	PolicyID       string    `json:"policy_id,omitempty"`
	PolicyVersion  int       `json:"policy_version,omitempty"`
	EnvironmentIDs []string  `json:"environment_ids"`
}

type Environment struct {
	ID            string    `json:"id"`
	ApplicationID string    `json:"application_id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"`
	CreatedAt     time.Time `json:"created_at"`
	PolicyID      string    `json:"policy_id,omitempty"`
	PolicyVersion int       `json:"policy_version,omitempty"`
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
	PolicyID      string             `json:"policy_id,omitempty"`
	PolicyVersion int                `json:"policy_version,omitempty"`
	IgnoredAt     time.Time          `json:"ignored_at,omitempty"`
	RuntimeState  *AgentRuntimeState `json:"runtime_state,omitempty"`
}

type AgentQuery struct {
	tenancy.Scope `json:"-"`
	ApplicationID string `json:"application_id,omitempty"`
	EnvironmentID string `json:"environment_id,omitempty"`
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

type PolicySet struct {
	ApplicationID string          `json:"application_id,omitempty"`
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Description   string          `json:"description"`
	CreatedAt     time.Time       `json:"created_at"`
	Active        *PolicyVersion  `json:"active,omitempty"`
	Versions      []PolicyVersion `json:"versions"`
}

type PolicyVersion struct {
	Version       int                `json:"version"`
	Status        string             `json:"status"`
	Rules         []Rule             `json:"rules"`
	CanaryPercent int                `json:"canary_percent"`
	CreatedAt     time.Time          `json:"created_at"`
	PublishedAt   time.Time          `json:"published_at,omitempty"`
	Config        *ApplicationConfig `json:"config,omitempty"`
}

type PolicyRollout struct {
	Version       int    `json:"version"`
	CanaryPercent int    `json:"canary_percent"`
	ApplicationID string `json:"application_id,omitempty"`
	EnvironmentID string `json:"environment_id,omitempty"`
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
	DeletedAt     *time.Time     `json:"deleted_at,omitempty"`
	DeletedBy     string         `json:"deleted_by,omitempty"`
}

const DefaultAgentOfflineTTL = 90 * time.Second

type SecurityEventQuery struct {
	tenancy.Scope    `json:"-"`
	ID               string    `json:"-"`
	Type             string    `json:"type,omitempty"`
	ApplicationID    string    `json:"application_id,omitempty"`
	EnvironmentID    string    `json:"environment_id,omitempty"`
	AgentID          string    `json:"agent_id,omitempty"`
	PolicyID         string    `json:"policy_id,omitempty"`
	Severity         string    `json:"severity,omitempty"`
	Hook             string    `json:"hook,omitempty"`
	OccurredAfter    time.Time `json:"occurred_after,omitempty"`
	OccurredBefore   time.Time `json:"occurred_before,omitempty"`
	Limit            int       `json:"limit,omitempty"`
	DeletedOnly      bool      `json:"deleted_only,omitempty"`
	IncludeDeleted   bool      `json:"include_deleted,omitempty"`
	ExcludeIDs       []string  `json:"-"`
	CursorOccurredAt time.Time `json:"-"`
	CursorID         string    `json:"-"`
}

type EventRecycleBinRequest struct {
	IDs []string `json:"ids"`
}

type EventRecycleBinReport struct {
	IDs   []string `json:"ids"`
	Count int      `json:"count"`
}

type Dependency struct {
	ID              string                    `json:"id"`
	ApplicationID   string                    `json:"application_id"`
	AgentID         string                    `json:"agent_id"`
	Name            string                    `json:"name"`
	Version         string                    `json:"version"`
	Ecosystem       string                    `json:"ecosystem"`
	PackagePath     string                    `json:"package_path,omitempty"`
	Licenses        []string                  `json:"licenses,omitempty"`
	Vulnerabilities []DependencyVulnerability `json:"vulnerabilities,omitempty"`
	ObservedAt      time.Time                 `json:"observed_at"`
}

type DependencyVulnerability struct {
	ID             string  `json:"id"`
	Severity       string  `json:"severity"`
	CVSS           float64 `json:"cvss,omitempty"`
	KnownExploited bool    `json:"known_exploited,omitempty"`
	FixedVersion   string  `json:"fixed_version,omitempty"`
}

type DependencyQuery struct {
	tenancy.Scope         `json:"-"`
	ApplicationID         string    `json:"application_id,omitempty"`
	AgentID               string    `json:"agent_id,omitempty"`
	Name                  string    `json:"name,omitempty"`
	Ecosystem             string    `json:"ecosystem,omitempty"`
	VulnerabilitySeverity string    `json:"vulnerability_severity,omitempty"`
	ObservedAfter         time.Time `json:"observed_after,omitempty"`
	ObservedBefore        time.Time `json:"observed_before,omitempty"`
	Limit                 int       `json:"limit,omitempty"`
}

type DependencySummary struct {
	DependencyCount           int            `json:"dependency_count"`
	VulnerableDependencyCount int            `json:"vulnerable_dependency_count"`
	KnownExploitedCount       int            `json:"known_exploited_count"`
	DependenciesByEcosystem   map[string]int `json:"dependencies_by_ecosystem"`
	VulnerabilitiesBySeverity map[string]int `json:"vulnerabilities_by_severity"`
}

type BaselineFinding struct {
	ID            string         `json:"id"`
	ApplicationID string         `json:"application_id"`
	EnvironmentID string         `json:"environment_id"`
	AgentID       string         `json:"agent_id"`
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

type BaselineFindingQuery struct {
	tenancy.Scope  `json:"-"`
	ApplicationID  string    `json:"application_id,omitempty"`
	EnvironmentID  string    `json:"environment_id,omitempty"`
	AgentID        string    `json:"agent_id,omitempty"`
	Severity       string    `json:"severity,omitempty"`
	Status         string    `json:"status,omitempty"`
	Category       string    `json:"category,omitempty"`
	ObservedAfter  time.Time `json:"observed_after,omitempty"`
	ObservedBefore time.Time `json:"observed_before,omitempty"`
	Limit          int       `json:"limit,omitempty"`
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

type Overview struct {
	ApplicationCount   int            `json:"application_count"`
	AgentCount         int            `json:"agent_count"`
	OnlineAgents       int            `json:"online_agents"`
	EventCount         int            `json:"event_count"`
	EventsByType       map[string]int `json:"events_by_type"`
	EventsBySeverity   map[string]int `json:"events_by_severity"`
	AttackTrend        []TrendPoint   `json:"attack_trend"`
	AttacksByHook      map[string]int `json:"attacks_by_hook"`
	AttacksByAlgorithm map[string]int `json:"attacks_by_algorithm"`
	AttacksByUserAgent map[string]int `json:"attacks_by_user_agent"`
	CrashCount         int            `json:"crash_count"`
}

type OverviewQuery struct {
	tenancy.Scope `json:"-"`
	ApplicationID string `json:"application_id,omitempty"`
	EnvironmentID string `json:"environment_id,omitempty"`
}

type EventOverview struct {
	EventCount       int            `json:"event_count"`
	EventsByType     map[string]int `json:"events_by_type"`
	EventsBySeverity map[string]int `json:"events_by_severity"`
}

type TrendPoint struct {
	BucketStart time.Time `json:"bucket_start"`
	Count       int       `json:"count"`
}

type RateLimitDecision struct {
	Allowed    bool          `json:"allowed"`
	Limit      int64         `json:"limit"`
	Remaining  int64         `json:"remaining"`
	RetryAfter time.Duration `json:"retry_after"`
}

type ObservabilityQuery struct {
	tenancy.Scope `json:"-"`
	ApplicationID string `json:"application_id,omitempty"`
	PolicyID      string `json:"policy_id,omitempty"`
}

type ObservabilityReport struct {
	RuleOverhead           []RuleOverhead      `json:"rule_overhead"`
	HookLatency            []HookLatency       `json:"hook_latency"`
	AgentOverhead          []AgentOverhead     `json:"agent_overhead"`
	PolicyPerformance      []PolicyPerformance `json:"policy_performance"`
	MaxAgentCPUOverheadPCT *float64            `json:"-"`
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

type RuleOverhead struct {
	PolicyID         string  `json:"policy_id"`
	PolicyVersion    int     `json:"policy_version"`
	RuleID           string  `json:"rule_id"`
	Hook             string  `json:"hook"`
	Executions       int     `json:"executions"`
	Blocked          int     `json:"blocked"`
	AverageLatencyUS float64 `json:"average_latency_us"`
	P95LatencyUS     int     `json:"p95_latency_us"`
	MaxLatencyUS     int     `json:"max_latency_us"`
}

type HookLatency struct {
	Hook             string  `json:"hook"`
	Calls            int     `json:"calls"`
	AverageLatencyUS float64 `json:"average_latency_us"`
	P50LatencyUS     int     `json:"p50_latency_us"`
	P95LatencyUS     int     `json:"p95_latency_us"`
	MaxLatencyUS     int     `json:"max_latency_us"`
}

type AgentOverhead struct {
	AgentID             string  `json:"agent_id"`
	Samples             int     `json:"samples"`
	CPUOverheadPCT      float64 `json:"cpu_overhead_pct"`
	MemoryOverheadBytes int64   `json:"memory_overhead_bytes"`
	HookLatencyP95US    int     `json:"hook_latency_p95_us"`
	RuleEvalP95US       int     `json:"rule_eval_p95_us"`
}

type PolicyPerformance struct {
	PolicyID         string  `json:"policy_id"`
	PolicyVersion    int     `json:"policy_version"`
	Samples          int     `json:"samples"`
	CPUOverheadPCT   float64 `json:"cpu_overhead_pct"`
	HookLatencyP95US int     `json:"hook_latency_p95_us"`
	RuleEvalP95US    int     `json:"rule_eval_p95_us"`
}

type RuleValidation struct {
	Valid  bool     `json:"valid"`
	Errors []string `json:"errors"`
}

type RuleTestResult struct {
	Matched    bool   `json:"matched"`
	Action     string `json:"action"`
	Algorithm  string `json:"algorithm"`
	Confidence int    `json:"confidence"`
}
