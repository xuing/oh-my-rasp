package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type Store interface {
	OperatorStore
	ListApplications(ctx context.Context) ([]Application, error)
	CreateApplication(ctx context.Context, actorID string, input Application) (Application, error)
	DeleteApplication(ctx context.Context, actorID string, appID string) error
	RotateApplicationSecret(ctx context.Context, actorID string, appID string) (Application, error)
	CreateEnvironment(ctx context.Context, actorID string, appID string, input Environment) (Environment, error)
	ListAgents(ctx context.Context, query AgentQuery) (AgentPage, error)
	GetAgent(ctx context.Context, agentID string) (AgentView, error)
	AgentStatusGroups(ctx context.Context, scope tenancy.Scope) ([]AgentStatusGroup, error)
	UpdateAgent(ctx context.Context, actorID string, agentID string, patch AgentPatch) (AgentView, error)
	DeleteAgents(ctx context.Context, actorID string, agentIDs []string) (AgentBatchOperationReport, error)
	RegisterAgent(ctx context.Context, appID string, appSecret string, input Agent) (Agent, error)
	AuthorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) error
	HeartbeatAgent(ctx context.Context, agentID string, status string, runtimeState ...*AgentRuntimeState) (Agent, error)
	GetAgentPolicy(ctx context.Context, agentID string) (AgentPolicy, error)
	ListPolicies(ctx context.Context, query PolicyQuery) ([]PolicySummary, error)
	GetPolicy(ctx context.Context, policyID string) (Policy, error)
	CreatePolicy(ctx context.Context, actorID string, draft PolicyDraft) (Policy, error)
	UpdatePolicy(ctx context.Context, actorID string, policyID string, patch PolicyPatch) (Policy, error)
	CreatePolicyVersion(ctx context.Context, actorID string, policyID string, rules []Rule, note string) (PolicyVersion, bool, error)
	RestorePolicyDefaults(ctx context.Context, actorID string, policyID string) (PolicyVersion, bool, error)
	GetPolicyVersion(ctx context.Context, policyID string, version int) (PolicyVersion, error)
	ListPolicyAssignments(ctx context.Context, query AssignmentQuery) (AssignmentList, error)
	ListPolicyAssignmentHistory(ctx context.Context, query AssignmentHistoryQuery) (AssignmentPage, error)
	PreviewPolicyAssignment(ctx context.Context, draft AssignmentDraft) (AssignmentPreview, error)
	ChangePolicyAssignment(ctx context.Context, actorID string, draft AssignmentDraft, expectedRevision int64) (PolicyAssignment, error)
	IngestEvent(ctx context.Context, event SecurityEvent) (SecurityEvent, error)
	IngestEventsBatch(ctx context.Context, events []SecurityEvent) (EventBatchIngestResult, error)
	RecordRuleOverhead(ctx context.Context, samples []RuleOverheadSample) error
	IngestDependency(ctx context.Context, dep Dependency) (Dependency, error)
	IngestBaselineFinding(ctx context.Context, finding BaselineFinding) (BaselineFinding, error)
	ListEvents(ctx context.Context, query SecurityEventQuery) ([]SecurityEvent, error)
	EventFreshness(ctx context.Context) (map[string]time.Time, error)
	SoftDeleteEvents(ctx context.Context, actorID string, request EventRecycleBinRequest) (EventRecycleBinReport, error)
	RestoreDeletedEvents(ctx context.Context, actorID string, request EventRecycleBinRequest) (EventRecycleBinReport, error)
	PurgeDeletedEvents(ctx context.Context, actorID string, request EventRecycleBinRequest) (EventRecycleBinReport, error)
	ListDependencies(ctx context.Context, query DependencyQuery) ([]Dependency, error)
	DependencySummary(ctx context.Context, queries ...DependencyQuery) (DependencySummary, error)
	ListBaselineFindings(ctx context.Context, query BaselineFindingQuery) ([]BaselineFinding, error)
	Overview(ctx context.Context, queries ...OverviewQuery) (Overview, error)
	Observability(ctx context.Context, query ObservabilityQuery) (ObservabilityReport, error)
	ListSystemSettings(ctx context.Context) ([]SystemSetting, error)
	UpsertSystemSetting(ctx context.Context, actorID string, setting SystemSetting) (SystemSetting, error)
	ListApplicationSettings(ctx context.Context, appID string, environmentID string) ([]ApplicationSetting, error)
	UpsertApplicationSetting(ctx context.Context, actorID string, setting ApplicationSetting) (ApplicationSetting, error)
	DeleteApplicationSetting(ctx context.Context, actorID string, appID string, environmentID string, key string) error
	ResolveApplicationConfig(ctx context.Context, appID string, environmentID string) (ApplicationConfig, error)
	MaintenanceCleanup(ctx context.Context, actorID string, request MaintenanceCleanupRequest) (MaintenanceCleanupReport, error)
	ListAlertRules(ctx context.Context, queries ...AlertRuleQuery) ([]AlertRule, error)
	CreateAlertRule(ctx context.Context, actorID string, input AlertRule) (AlertRule, error)
	UpdateAlertRule(ctx context.Context, actorID string, alertRuleID string, input AlertRule) (AlertRule, error)
	ListAlertDeliveries(ctx context.Context, queries ...AlertDeliveryQuery) ([]AlertDelivery, error)
	ListQueuedAlertDeliveries(ctx context.Context, limit int) ([]AlertDelivery, error)
	ClaimAlertDeliveries(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) ([]AlertDelivery, error)
	CompleteAlertDelivery(ctx context.Context, workerID string, deliveryID string, status string, lastError string, deliveredAt *time.Time, nextAttemptAt *time.Time) (AlertDelivery, error)
	RecordAlertDeliveryAttempt(ctx context.Context, deliveryID string, status string, lastError string, deliveredAt *time.Time) (AlertDelivery, error)
	RecordAuditLog(ctx context.Context, actorID string, action string, resource string, details map[string]any) error
	ListAuditLogs(ctx context.Context) ([]AuditLog, error)
	ResourceOwners(ctx context.Context, kind ResourceKind, ids []string) (map[string]string, error)
}

type MemoryStore struct {
	mu                  sync.RWMutex
	now                 func() time.Time
	agentOfflineTTL     time.Duration
	organization        Organization
	users               map[string]User
	sessions            map[string]Session
	applications        map[string]Application
	environments        map[string]Environment
	agents              map[string]Agent
	events              map[string]SecurityEvent
	dependencies        map[string]Dependency
	baselineFindings    map[string]BaselineFinding
	settings            map[string]SystemSetting
	applicationSettings map[string]ApplicationSetting
	alertRules          map[string]AlertRule
	alertDeliveries     map[string]AlertDelivery
	auditLogs           []AuditLog

	policyState
}

type MemorySeed struct {
	AdminEmail             string
	AdminPassword          string
	AdminName              string
	ApplicationID          string
	ApplicationName        string
	ApplicationDescription string
	ApplicationSecret      string
	EnvironmentID          string
	EnvironmentName        string
	EnvironmentKind        string
}

func NewMemoryStore(now func() time.Time) *MemoryStore {
	return NewMemoryStoreWithSeed(now, MemorySeed{})
}

func NewMemoryStoreWithSeed(now func() time.Time, seed MemorySeed) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	seed = normalizeMemorySeed(seed)
	store := &MemoryStore{
		now:                 now,
		agentOfflineTTL:     DefaultAgentOfflineTTL,
		organization:        Organization{ID: "org_default", Name: "Default Organization"},
		users:               make(map[string]User),
		sessions:            make(map[string]Session),
		applications:        make(map[string]Application),
		environments:        make(map[string]Environment),
		agents:              make(map[string]Agent),
		events:              make(map[string]SecurityEvent),
		dependencies:        make(map[string]Dependency),
		baselineFindings:    make(map[string]BaselineFinding),
		settings:            make(map[string]SystemSetting),
		applicationSettings: make(map[string]ApplicationSetting),
		alertRules:          make(map[string]AlertRule),
		alertDeliveries:     make(map[string]AlertDelivery),
	}
	admin := User{
		ID:           "usr_admin",
		Email:        seed.AdminEmail,
		Name:         seed.AdminName,
		PasswordHash: mustHashMemoryPassword(seed.AdminPassword),
		Roles:        []Role{RoleAdmin, RoleSecurityEngineer},
		CreatedAt:    now(),
		UpdatedAt:    now(),
	}
	store.users[admin.ID] = admin
	app := Application{
		ID:          seed.ApplicationID,
		Name:        seed.ApplicationName,
		Description: seed.ApplicationDescription,
		Secret:      seed.ApplicationSecret,
		CreatedAt:   now(),
	}
	env := Environment{
		ID:            seed.EnvironmentID,
		ApplicationID: app.ID,
		Name:          seed.EnvironmentName,
		Kind:          seed.EnvironmentKind,
		CreatedAt:     now(),
	}
	app.EnvironmentIDs = []string{env.ID}
	store.applications[app.ID] = app
	store.environments[env.ID] = env
	for _, setting := range DefaultSystemSettings(now()) {
		store.settings[setting.Key] = setting
	}
	store.seedApplicationSettings(app.ID, "", now())
	return store
}

func normalizeMemorySeed(seed MemorySeed) MemorySeed {
	if strings.TrimSpace(seed.AdminEmail) == "" {
		seed.AdminEmail = "admin@ohmyrasp.local"
	}
	if strings.TrimSpace(seed.AdminName) == "" {
		seed.AdminName = "Default Admin"
	}
	if seed.AdminPassword == "" {
		seed.AdminPassword = newSecret()
	}
	if strings.TrimSpace(seed.ApplicationID) == "" {
		seed.ApplicationID = "app_default"
	}
	if strings.TrimSpace(seed.ApplicationName) == "" {
		seed.ApplicationName = "Local Java Service"
	}
	if strings.TrimSpace(seed.ApplicationDescription) == "" {
		seed.ApplicationDescription = "Local development application"
	}
	if seed.ApplicationSecret == "" {
		seed.ApplicationSecret = newSecret()
	}
	if strings.TrimSpace(seed.EnvironmentID) == "" {
		seed.EnvironmentID = "env_default"
	}
	if strings.TrimSpace(seed.EnvironmentName) == "" {
		seed.EnvironmentName = "production"
	}
	if strings.TrimSpace(seed.EnvironmentKind) == "" {
		seed.EnvironmentKind = "production"
	}
	return seed
}

func normalizeStringList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func (s *MemoryStore) ListAuditLogs(_ context.Context) ([]AuditLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	logs := append([]AuditLog(nil), s.auditLogs...)
	sort.Slice(logs, func(i, j int) bool { return logs[i].CreatedAt.After(logs[j].CreatedAt) })
	return logs, nil
}

func (s *MemoryStore) RecordAuditLog(_ context.Context, actorID string, action string, resource string, details map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit(actorID, action, resource, details)
	return nil
}

func (s *MemoryStore) audit(actorID string, action string, resource string, details map[string]any) {
	s.auditLogs = append(s.auditLogs, AuditLog{
		ID:        newID("aud"),
		ActorID:   actorID,
		Action:    action,
		Resource:  resource,
		Details:   details,
		CreatedAt: s.now(),
	})
}

func copyStringAnyMap(values map[string]any) map[string]any {
	copied := make(map[string]any, len(values))
	maps.Copy(copied, values)
	return copied
}

func actorIDForAgent(agentID string) string {
	if strings.TrimSpace(agentID) == "" {
		return "collector"
	}
	return agentID
}

func newID(prefix string) string {
	return NewID(prefix)
}

func NewID(prefix string) string {
	return prefix + "_" + newSecret()[:16]
}

func newSecret() string {
	return NewSecret()
}

func NewSecret() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(bytes[:])
}

func first[T any](items []T) T {
	if len(items) == 0 {
		var zero T
		return zero
	}
	return items[0]
}
