package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type Store interface {
	OperatorStore
	ListApplications(ctx context.Context, scope tenancy.Scope) ([]Application, error)
	GetApplication(ctx context.Context, appID string) (Application, error)
	CreateApplication(ctx context.Context, actorID string, input Application) (Application, error)
	UpdateApplication(ctx context.Context, actorID string, appID string, patch ApplicationPatch) (Application, error)
	DeleteApplication(ctx context.Context, actorID string, appID string) error
	RotateApplicationSecret(ctx context.Context, actorID string, appID string, expectedVersion int64) (ApplicationSecret, error)
	CreateEnvironment(ctx context.Context, actorID string, appID string, input Environment) (Environment, error)
	UpdateEnvironment(ctx context.Context, actorID string, appID string, envID string, patch EnvironmentPatch) (Environment, error)
	DeleteEnvironment(ctx context.Context, actorID string, appID string, envID string) error
	ListAgents(ctx context.Context, query AgentQuery) (AgentPage, error)
	// FleetHealth summarizes every agent ListAgents lists for the query, on
	// all its pages.
	FleetHealth(ctx context.Context, query AgentQuery) (FleetHealth, error)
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
	// ListEvents, EventFacets and GetEvent browse events in the caller's
	// applications (the scope on ctx) and never return purged ones.
	ListEvents(ctx context.Context, filter EventFilter, after *EventCursor, limit int) (EventPage, error)
	EventFacets(ctx context.Context, filter EventFilter) (EventFacets, error)
	GetEvent(ctx context.Context, eventID string) (SecurityEvent, error)
	EventFreshness(ctx context.Context) (map[string]time.Time, error)
	// DeleteEvents, RestoreEvents and PurgeEvents return the ids they changed,
	// in request order; ids already in the requested state are left out.
	DeleteEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error)
	RestoreEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error)
	PurgeEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error)
	ListDependencies(ctx context.Context, query DependencyQuery) (DependencyPage, error)
	// StreamDependencies visits every dependency the query selects, in list
	// order and without paging; an error from visit stops it.
	StreamDependencies(ctx context.Context, query DependencyQuery, visit func(Dependency) error) error
	DependencySummary(ctx context.Context, query DependencyQuery) (DependencySummary, error)
	ListBaselineFindings(ctx context.Context, query BaselineFindingQuery) (BaselineFindingPage, error)
	Overview(ctx context.Context, query OverviewQuery) (Overview, error)
	EventTotals(ctx context.Context, scope tenancy.Scope) (EventTotals, error)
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
	events              map[string]SecurityEvent
	dependencies        map[string]Dependency
	baselineFindings    map[string]BaselineFinding
	settings            map[string]SystemSetting
	applicationSettings map[string]ApplicationSetting
	alertRules          map[string]AlertRule
	alertDeliveries     map[string]AlertDelivery
	auditLogs           []AuditLog
	checkPassword       PasswordCheck

	analyticsState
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
	store, err := NewMemoryStoreWithSeed(now, MemorySeed{})
	if err != nil {
		// The default seed's administrator email is a valid account email.
		panic(err)
	}
	return store
}

// NewMemoryStoreWithSeed builds a store holding the seed's administrator,
// application and environment. The administrator's email is held to the
// invariant of every account email (NormalizeAccountEmail).
func NewMemoryStoreWithSeed(now func() time.Time, seed MemorySeed) (*MemoryStore, error) {
	if now == nil {
		now = time.Now
	}
	seed, err := normalizeMemorySeed(seed)
	if err != nil {
		return nil, err
	}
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
	app.SecretVersion = 1
	env := Environment{
		ID:            seed.EnvironmentID,
		ApplicationID: app.ID,
		Name:          seed.EnvironmentName,
		Kind:          seed.EnvironmentKind,
		CreatedAt:     now(),
	}
	store.applications[app.ID] = app
	store.environments[env.ID] = env
	for _, setting := range DefaultSystemSettings(now()) {
		store.settings[setting.Key] = setting
	}
	store.seedApplicationSettings(app.ID, "", now())
	return store, nil
}

func normalizeMemorySeed(seed MemorySeed) (MemorySeed, error) {
	if strings.TrimSpace(seed.AdminEmail) == "" {
		seed.AdminEmail = "admin@ohmyrasp.local"
	}
	email, err := NormalizeAccountEmail(seed.AdminEmail)
	if err != nil {
		return MemorySeed{}, fmt.Errorf("bootstrap administrator email: %w", err)
	}
	seed.AdminEmail = email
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
	return seed, nil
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
	logs := make([]AuditLog, len(s.auditLogs))
	for i, log := range s.auditLogs {
		log.Details = cloneEventAttributes(log.Details)
		logs[i] = log
	}
	sort.Slice(logs, func(i, j int) bool { return logs[i].CreatedAt.After(logs[j].CreatedAt) })
	return logs, nil
}

func (s *MemoryStore) RecordAuditLog(_ context.Context, actorID string, action string, resource string, details map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit(actorID, action, resource, details)
	return nil
}

// audit records an entry with its details as Postgres keeps them, through
// JSON, so the record shares nothing with the caller and reads back alike in
// both stores.
func (s *MemoryStore) audit(actorID string, action string, resource string, details map[string]any) {
	recorded, err := canonicalEventAttributes(details)
	if err != nil {
		recorded = map[string]any{}
	}
	s.auditLogs = append(s.auditLogs, AuditLog{
		ID:        newID("aud"),
		ActorID:   actorID,
		Action:    action,
		Resource:  resource,
		Details:   recorded,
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

// WorkerID names a background worker by its kind and host, unique to this
// process, so the leases it holds say who holds them.
func WorkerID(kind string) string {
	host, err := os.Hostname()
	host = strings.TrimSpace(host)
	if err != nil || host == "" {
		host = "api"
	}
	return fmt.Sprintf("%s-%s-%s", kind, host, NewID("w"))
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
