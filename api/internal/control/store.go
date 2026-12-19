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
)

type Store interface {
	OperatorStore
	ListApplications(ctx context.Context) ([]Application, error)
	CreateApplication(ctx context.Context, actorID string, input Application) (Application, error)
	DeleteApplication(ctx context.Context, actorID string, appID string) error
	RotateApplicationSecret(ctx context.Context, actorID string, appID string) (Application, error)
	CreateEnvironment(ctx context.Context, actorID string, appID string, input Environment) (Environment, error)
	ListAgents(ctx context.Context, queries ...AgentQuery) ([]Agent, error)
	UpdateAgentAlias(ctx context.Context, actorID string, agentID string, alias string) (Agent, error)
	SetAgentIgnored(ctx context.Context, actorID string, agentID string, ignored bool) (Agent, error)
	DeleteAgents(ctx context.Context, actorID string, agentIDs []string) (AgentBatchOperationReport, error)
	RegisterAgent(ctx context.Context, appID string, appSecret string, input Agent) (Agent, error)
	AuthorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) error
	HeartbeatAgent(ctx context.Context, agentID string, status string, runtimeState ...*AgentRuntimeState) (Agent, error)
	GetAgentPolicy(ctx context.Context, agentID string) (PolicyVersion, error)
	ListPolicies(ctx context.Context) ([]PolicySet, error)
	CreatePolicy(ctx context.Context, actorID string, input PolicySet) (PolicySet, error)
	AddPolicyVersion(ctx context.Context, actorID string, policyID string, rules []Rule) (PolicySet, error)
	UpdatePolicyVersionRules(ctx context.Context, actorID string, policyID string, version int, rules []Rule) (PolicySet, error)
	RestoreDefaultPolicy(ctx context.Context, actorID string, policyID string) (PolicySet, error)
	ValidateRules(ctx context.Context, rules []Rule) RuleValidation
	TestRule(ctx context.Context, rule Rule, event SecurityEvent) RuleTestResult
	RolloutPolicy(ctx context.Context, actorID string, policyID string, rollout PolicyRollout) (PolicySet, error)
	RollbackPolicy(ctx context.Context, actorID string, policyID string) (PolicySet, error)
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
	GetAlertRule(ctx context.Context, alertRuleID string) (AlertRule, error)
	CreateAlertRule(ctx context.Context, actorID string, input AlertRule) (AlertRule, error)
	UpdateAlertRule(ctx context.Context, actorID string, alertRuleID string, patch AlertRulePatch) (AlertRule, error)
	DeleteAlertRule(ctx context.Context, actorID string, alertRuleID string) error
	ListAlertDeliveries(ctx context.Context, queries ...AlertDeliveryQuery) ([]AlertDelivery, error)
	// ClaimAlertDeliveries leases up to limit due deliveries to workerID, oldest
	// first. A due delivery whose rule left the activation that queued it, or
	// whose application or rule's application was deleted, is cancelled
	// instead of claimed.
	ClaimAlertDeliveries(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) ([]AlertDelivery, error)
	// BeginAlertDispatch is the last step before a webhook is sent: it succeeds
	// only for the current claim, under a lease still live on the store's
	// clock, on a delivery still queued, not yet dispatching and still
	// sendable, and it extends the lease to last sendWithin from now. From then
	// on no cancellation can recall the send. Any other state is ErrLeaseLost
	// and the worker must not send; a delivery that can never be sent again is
	// cancelled on the way.
	BeginAlertDispatch(ctx context.Context, workerID string, deliveryID string, sendWithin time.Duration) error
	// CompleteAlertDelivery records how a send that began ended: delivered,
	// failed, or queued for another attempt after retryAfter. A send that did
	// not deliver after its rule left the activation that queued it is
	// cancelled instead, neither retried nor failed, with the attempt and its
	// error kept. lastError is the worker's own wording, shown to readers who
	// may not see the target, and is recorded as sanitized.
	CompleteAlertDelivery(ctx context.Context, workerID string, deliveryID string, status string, lastError string, retryAfter time.Duration) (AlertDelivery, error)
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
	policies            map[string]PolicySet
	events              map[string]SecurityEvent
	dependencies        map[string]Dependency
	baselineFindings    map[string]BaselineFinding
	settings            map[string]SystemSetting
	applicationSettings map[string]ApplicationSetting
	alertRules          map[string]AlertRule
	alertDeliveries     map[string]AlertDelivery
	auditLogs           []AuditLog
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
		policies:            make(map[string]PolicySet),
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
