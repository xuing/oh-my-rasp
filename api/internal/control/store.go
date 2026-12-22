package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"strings"
	"time"
)

// Store keeps the installation. Its lists and totals hold only the applications
// of the scope on ctx (tenancy.FromContext), and a context without one sees
// nothing: a caller no user signed in for states its own (tenancy.WithScope).
// A record named by its id was checked against the scope at the request edge,
// which asks ResourceOwners whose it is.
type Store interface {
	OperatorStore
	ListApplications(ctx context.Context) ([]Application, error)
	GetApplication(ctx context.Context, appID string) (Application, error)
	CreateApplication(ctx context.Context, input Application) (Application, error)
	UpdateApplication(ctx context.Context, appID string, patch ApplicationPatch) (Application, error)
	DeleteApplication(ctx context.Context, appID string) error
	RotateApplicationSecret(ctx context.Context, appID string, expectedVersion int64) (ApplicationSecret, error)
	CreateEnvironment(ctx context.Context, appID string, input Environment) (Environment, error)
	UpdateEnvironment(ctx context.Context, appID string, envID string, patch EnvironmentPatch) (Environment, error)
	DeleteEnvironment(ctx context.Context, appID string, envID string) error
	ListAgents(ctx context.Context, query AgentQuery) (AgentPage, error)
	// FleetHealth summarizes every agent ListAgents lists for the query, on
	// all its pages.
	FleetHealth(ctx context.Context, query AgentQuery) (FleetHealth, error)
	GetAgent(ctx context.Context, agentID string) (AgentView, error)
	AgentStatusGroups(ctx context.Context) ([]AgentStatusGroup, error)
	UpdateAgent(ctx context.Context, agentID string, patch AgentPatch) (AgentView, error)
	DeleteAgents(ctx context.Context, agentIDs []string) (AgentBatchOperationReport, error)
	RegisterAgent(ctx context.Context, input Agent) (Agent, error)
	AuthorizeAgent(ctx context.Context, appID string, appSecret string, environmentID string, agentID string) (AgentCredential, error)
	HeartbeatAgent(ctx context.Context, agentID string, status string, runtimeState ...*AgentRuntimeState) (Agent, error)
	GetAgentPolicy(ctx context.Context, agentID string) (AgentPolicy, error)
	ListPolicies(ctx context.Context, query PolicyQuery) ([]PolicySummary, error)
	GetPolicy(ctx context.Context, policyID string) (Policy, error)
	CreatePolicy(ctx context.Context, draft PolicyDraft) (Policy, error)
	UpdatePolicy(ctx context.Context, policyID string, patch PolicyPatch) (Policy, error)
	// CreatePolicyVersion and RestorePolicyDefaults make a version drafted
	// when basedOnLatest was the policy's latest version number.
	CreatePolicyVersion(ctx context.Context, policyID string, rules []Rule, note string, basedOnLatest int) (PolicyVersion, bool, error)
	RestorePolicyDefaults(ctx context.Context, policyID string, action string, basedOnLatest int) (PolicyVersion, bool, error)
	GetPolicyVersion(ctx context.Context, policyID string, version int) (PolicyVersion, error)
	ListPolicyAssignments(ctx context.Context, query AssignmentQuery) (AssignmentList, error)
	PolicyCoverage(ctx context.Context, query AssignmentQuery) ([]PolicyCoverage, error)
	ListPolicyAssignmentHistory(ctx context.Context, query AssignmentHistoryQuery) (AssignmentPage, error)
	PreviewPolicyAssignment(ctx context.Context, draft AssignmentDraft) (AssignmentPreview, error)
	ChangePolicyAssignment(ctx context.Context, draft AssignmentDraft, expectedRevision int64) (PolicyAssignment, error)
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
	DeleteEvents(ctx context.Context, eventIDs []string) ([]string, error)
	RestoreEvents(ctx context.Context, eventIDs []string) ([]string, error)
	PurgeEvents(ctx context.Context, eventIDs []string) ([]string, error)
	ListDependencies(ctx context.Context, query DependencyQuery) (DependencyPage, error)
	// StreamDependencies visits every dependency the query selects, in list
	// order and without paging; an error from visit stops it.
	StreamDependencies(ctx context.Context, query DependencyQuery, visit func(Dependency) error) error
	DependencySummary(ctx context.Context, query DependencyQuery) (DependencySummary, error)
	ListBaselineFindings(ctx context.Context, query BaselineFindingQuery) (BaselineFindingPage, error)
	// ListBaselineChecks groups what ListBaselineFindings selects by check,
	// worst check first.
	ListBaselineChecks(ctx context.Context, query BaselineFindingQuery) (BaselineCheckPage, error)
	Overview(ctx context.Context, query OverviewQuery) (Overview, error)
	EventTotals(ctx context.Context) (EventTotals, error)
	Observability(ctx context.Context, query ObservabilityQuery) (ObservabilityReport, error)
	// GetSystemSettings is the one reader of the installation-wide settings:
	// the fleet's version status and the connect snippet read them here.
	GetSystemSettings(ctx context.Context) (SystemSettings, error)
	UpdateSystemSettings(ctx context.Context, change SystemSettingsChange) (SystemSettings, error)
	ScopeSettings(ctx context.Context, scope SettingsScope) (ScopeSettings, error)
	UpdateScopeSettings(ctx context.Context, scope SettingsScope, patch SettingsPatch) (ScopeSettings, error)
	ResolveApplicationConfig(ctx context.Context, appID string, environmentID string) (ApplicationConfig, error)
	MaintenanceCleanup(ctx context.Context, request MaintenanceCleanupRequest) (MaintenanceCleanupReport, error)
	ListAlertRules(ctx context.Context, queries ...AlertRuleQuery) ([]AlertRule, error)
	GetAlertRule(ctx context.Context, alertRuleID string) (AlertRule, error)
	CreateAlertRule(ctx context.Context, input AlertRule) (AlertRule, error)
	UpdateAlertRule(ctx context.Context, alertRuleID string, patch AlertRulePatch) (AlertRule, error)
	DeleteAlertRule(ctx context.Context, alertRuleID string) error
	ListAlertDeliveries(ctx context.Context, queries ...AlertDeliveryQuery) ([]AlertDelivery, error)
	// DispatchAlertDelivery is where a send becomes irrevocable: it takes the
	// oldest due delivery no other dispatch holds, confirms it may still be
	// sent, counts the attempt and commits it as in flight under
	// dispatch.Token for dispatch.Lease on the store's clock, before it
	// returns. Until then a disable, a delete or an application's deletion
	// cancels the delivery; from then on none can, and only a completion
	// under the same token settles it. Due deliveries it meets that may no
	// longer be sent are cancelled, and those whose attempts are spent are
	// failed, on the way. It reports false when nothing is due.
	DispatchAlertDelivery(ctx context.Context, dispatch AlertDispatch) (AlertDelivery, bool, error)
	// CompleteAlertDelivery records how the send of the dispatch token ended:
	// delivered, failed, or queued for another attempt after retryAfter. A send
	// that did not deliver after its rule left the activation that queued it
	// is cancelled instead, neither retried nor failed, with its attempt and
	// error kept. lastError is the worker's own wording, shown to readers who
	// may not see the target, and is recorded as sanitized. ErrLeaseLost means
	// the dispatch no longer holds the delivery: another dispatch took it over
	// after the lease ran out, or it was erased.
	CompleteAlertDelivery(ctx context.Context, token string, deliveryID string, status string, lastError string, retryAfter time.Duration) (AlertDelivery, error)
	RecordAuditLog(ctx context.Context, action AuditAction, resource string, details map[string]any) error
	ListAuditLogs(ctx context.Context, filter AuditFilter, after *AuditCursor, limit int) (AuditPage, error)
	GetAuditLog(ctx context.Context, auditLogID string) (AuditLog, error)
	ExportAuditLogs(ctx context.Context, filter AuditFilter, limit int) (AuditExport, error)
	ResourceOwners(ctx context.Context, kind ResourceKind, ids []string) (map[string]string, error)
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

func copyStringAnyMap(values map[string]any) map[string]any {
	copied := make(map[string]any, len(values))
	maps.Copy(copied, values)
	return copied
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
