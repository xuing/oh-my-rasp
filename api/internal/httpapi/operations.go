package httpapi

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"unicode"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// principal is the kind of caller an operation serves. The edge authenticates
// whatever credentials a request carries; the registry then refuses a caller
// of the wrong kind, so agent credentials never reach a console operation and
// a session never reaches an agent operation.
type principal int

const (
	principalPublic principal = iota
	principalUser
	principalAgent
)

// operation is the registry entry of one generated strict operation.
type operation struct {
	principal principal
	// permission and scope apply to users only.
	permission permission
	scope      scopeRule
	// reads marks an operation that changes nothing although its input
	// travels in a POST body; it answers out-of-scope resources like a read.
	reads bool
}

var (
	publicOp = operation{principal: principalPublic}
	agentOp  = operation{principal: principalAgent}
)

func userOp(permission permission, scope scopeRule) operation {
	return operation{principal: principalUser, permission: permission, scope: scope}
}

func (op operation) readOnly() operation {
	op.reads = true
	return op
}

// operations holds every operation of the generated strict interface, keyed
// by its strict name. A test fails when an operation has no entry.
var operations = map[string]operation{
	"GetHealth":    publicOp,
	"GetReadiness": publicOp,
	"GetMetrics":   publicOp, // the edge applies its own bearer gate
	"GetVersion":   publicOp,
	"Login":        publicOp, // the edge throttles it

	"RegisterAgent":          agentOp,
	"HeartbeatAgent":         agentOp,
	"GetAgentPolicy":         agentOp,
	"IngestEventBatch":       agentOp,
	"IngestRuleOverhead":     agentOp,
	"IngestAttackEvent":      agentOp,
	"IngestHookEvent":        agentOp,
	"IngestPerformanceEvent": agentOp,
	"IngestCrashEvent":       agentOp,
	"IngestErrorEvent":       agentOp,
	"IngestDependency":       agentOp,
	"IngestBaselineFinding":  agentOp,

	"Logout":            userOp(permissionReadProfile, unscoped),
	"GetMe":             userOp(permissionReadProfile, unscoped),
	"ChangeOwnPassword": userOp(permissionReadProfile, unscoped),
	"ListUsers":         userOp(permissionReadUsers, wholeOrganization),
	"CreateUser":        userOp(permissionManageUsers, wholeOrganization),
	"UpdateUser":        userOp(permissionManageUsers, administrators),
	"DeleteUser":        userOp(permissionManageUsers, administrators),
	"ResetUserPassword": userOp(permissionManageUsers, administrators),

	"ListApplications":        userOp(permissionReadApplications, unscoped),
	"CreateApplication":       userOp(permissionManageApplications, wholeOrganization),
	"GetApplication":          userOp(permissionReadApplications, application(func(r generated.GetApplicationRequestObject) string { return r.AppID })),
	"UpdateApplication":       userOp(permissionManageApplications, application(func(r generated.UpdateApplicationRequestObject) string { return r.AppID })),
	"DeleteApplication":       userOp(permissionManageApplications, application(func(r generated.DeleteApplicationRequestObject) string { return r.AppID })),
	"RotateApplicationSecret": userOp(permissionManageApplications, application(func(r generated.RotateApplicationSecretRequestObject) string { return r.AppID })),
	"CreateEnvironment":       userOp(permissionManageApplications, application(func(r generated.CreateEnvironmentRequestObject) string { return r.AppID })),
	"UpdateEnvironment": userOp(permissionManageApplications, environment(func(r generated.UpdateEnvironmentRequestObject) (string, string) {
		return r.AppID, r.EnvID
	})),
	"DeleteEnvironment": userOp(permissionManageApplications, environment(func(r generated.DeleteEnvironmentRequestObject) (string, string) {
		return r.AppID, r.EnvID
	})),

	"GetApplicationSettings":    userOp(permissionReadSettings, application(func(r generated.GetApplicationSettingsRequestObject) string { return r.AppID })),
	"UpdateApplicationSettings": userOp(permissionManageSettings, application(func(r generated.UpdateApplicationSettingsRequestObject) string { return r.AppID })),
	"GetEnvironmentSettings": userOp(permissionReadSettings, environment(func(r generated.GetEnvironmentSettingsRequestObject) (string, string) {
		return r.AppID, r.EnvID
	})),
	"UpdateEnvironmentSettings": userOp(permissionManageSettings, environment(func(r generated.UpdateEnvironmentSettingsRequestObject) (string, string) {
		return r.AppID, r.EnvID
	})),

	"ListAgents": userOp(permissionReadAgents, filters(func(r generated.ListAgentsRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),
	"GetAgent":    userOp(permissionReadAgents, owned(control.ResourceAgent, func(r generated.GetAgentRequestObject) []string { return []string{r.AgentID} })),
	"UpdateAgent": userOp(permissionManageAgents, owned(control.ResourceAgent, func(r generated.UpdateAgentRequestObject) []string { return []string{r.AgentID} })),
	"DeleteAgent": userOp(permissionManageAgents, owned(control.ResourceAgent, func(r generated.DeleteAgentRequestObject) []string { return []string{r.AgentID} })),
	"DeleteAgents": userOp(permissionManageAgents, owned(control.ResourceAgent, func(r generated.DeleteAgentsRequestObject) []string {
		return bodyIDs(r.Body, func(b *generated.DeleteAgentsJSONRequestBody) []string { return b.Ids })
	})),

	"ListPolicies":          userOp(permissionReadPolicies, unscoped),
	"ListPolicyAlgorithms":  userOp(permissionReadPolicies, unscoped),
	"GetPolicy":             userOp(permissionReadPolicies, policy(func(r generated.GetPolicyRequestObject) string { return r.PolicyID })),
	"GetPolicyVersion":      userOp(permissionReadPolicies, policy(func(r generated.GetPolicyVersionRequestObject) string { return r.PolicyID })),
	"UpdatePolicy":          userOp(permissionManagePolicies, policy(func(r generated.UpdatePolicyRequestObject) string { return r.PolicyID })),
	"CreatePolicyVersion":   userOp(permissionManagePolicies, policy(func(r generated.CreatePolicyVersionRequestObject) string { return r.PolicyID })),
	"RestorePolicyDefaults": userOp(permissionManagePolicies, policy(func(r generated.RestorePolicyDefaultsRequestObject) string { return r.PolicyID })),
	"CreatePolicy": userOp(permissionManagePolicies, application(func(r generated.CreatePolicyRequestObject) string {
		return bodyString(r.Body, func(b *generated.CreatePolicyJSONRequestBody) *string { return b.ApplicationId })
	})),
	"ValidatePolicyRules": userOp(permissionEvaluatePolicies, unscoped).readOnly(),
	"TestPolicyRule": userOp(permissionEvaluatePolicies, owned(control.ResourceEvent, func(r generated.TestPolicyRuleRequestObject) []string {
		return optionalID(bodyString(r.Body, func(b *generated.TestPolicyRuleJSONRequestBody) *string { return b.EventId }))
	})).readOnly(),
	"ListPolicyAssignments": userOp(permissionReadPolicies, filters(func(r generated.ListPolicyAssignmentsRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId}
	})),
	"ListPolicyAssignmentHistory": userOp(permissionReadPolicies, filters(func(r generated.ListPolicyAssignmentHistoryRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),
	"CreatePolicyAssignment": userOp(permissionManagePolicies, assignment(func(r generated.CreatePolicyAssignmentRequestObject) (*generated.PolicyScope, *string) {
		if r.Body == nil {
			return nil, nil
		}
		return &r.Body.Scope, r.Body.PolicyId
	})),
	"PreviewPolicyAssignment": userOp(permissionManagePolicies, assignment(func(r generated.PreviewPolicyAssignmentRequestObject) (*generated.PolicyScope, *string) {
		if r.Body == nil {
			return nil, nil
		}
		return &r.Body.Scope, r.Body.PolicyId
	})).readOnly(),

	"ListEvents": userOp(permissionReadEvents, filters(func(r generated.ListEventsRequestObject) filterSet {
		p := r.Params
		return filterSet{application: p.ApplicationId, environment: p.EnvironmentId, agent: p.AgentId, policy: p.PolicyId}
	})),
	"GetEventFacets": userOp(permissionReadEvents, filters(func(r generated.GetEventFacetsRequestObject) filterSet {
		p := r.Params
		return filterSet{application: p.ApplicationId, environment: p.EnvironmentId, agent: p.AgentId, policy: p.PolicyId}
	})),
	"GetEvent":        userOp(permissionReadEvents, owned(control.ResourceEvent, func(r generated.GetEventRequestObject) []string { return []string{r.EventID} })),
	"ExportEventCase": userOp(permissionReadEvents, owned(control.ResourceEvent, func(r generated.ExportEventCaseRequestObject) []string { return []string{r.EventID} })).readOnly(),
	"DeleteEvents": userOp(permissionManageEvents, owned(control.ResourceEvent, func(r generated.DeleteEventsRequestObject) []string {
		return bodyIDs(r.Body, func(b *generated.DeleteEventsJSONRequestBody) []string { return b.Ids })
	})),
	"RestoreEvents": userOp(permissionManageEvents, owned(control.ResourceEvent, func(r generated.RestoreEventsRequestObject) []string {
		return bodyIDs(r.Body, func(b *generated.RestoreEventsJSONRequestBody) []string { return b.Ids })
	})),
	"PurgeEvents": userOp(permissionManageEvents, owned(control.ResourceEvent, func(r generated.PurgeEventsRequestObject) []string {
		return bodyIDs(r.Body, func(b *generated.PurgeEventsJSONRequestBody) []string { return b.Ids })
	})),

	"ListDependencies": userOp(permissionReadEvents, filters(func(r generated.ListDependenciesRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),
	"ExportDependencies": userOp(permissionReadEvents, filters(func(r generated.ExportDependenciesRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),
	"GetDependencySummary": userOp(permissionReadEvents, filters(func(r generated.GetDependencySummaryRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),
	"ListBaselineFindings": userOp(permissionReadEvents, filters(func(r generated.ListBaselineFindingsRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),

	"GetOverviewAnalytics": userOp(permissionReadAnalytics, filters(func(r generated.GetOverviewAnalyticsRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),
	"GetObservabilityAnalytics": userOp(permissionReadAnalytics, filters(func(r generated.GetObservabilityAnalyticsRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, environment: r.Params.EnvironmentId}
	})),

	"ListAlertRules": userOp(permissionReadAlertRules, filters(func(r generated.ListAlertRulesRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId}
	})),
	"GetAlertRule":    userOp(permissionReadAlertRules, alertRule(func(r generated.GetAlertRuleRequestObject) string { return r.AlertRuleID })),
	"UpdateAlertRule": userOp(permissionManageAlertRules, owned(control.ResourceAlertRule, func(r generated.UpdateAlertRuleRequestObject) []string { return []string{r.AlertRuleID} })),
	"DeleteAlertRule": userOp(permissionManageAlertRules, owned(control.ResourceAlertRule, func(r generated.DeleteAlertRuleRequestObject) []string { return []string{r.AlertRuleID} })),
	"CreateAlertRule": userOp(permissionManageAlertRules, application(func(r generated.CreateAlertRuleRequestObject) string {
		return bodyString(r.Body, func(b *generated.CreateAlertRuleJSONRequestBody) *string { return b.ApplicationId })
	})),
	"TestAlertTarget": userOp(permissionManageAlertRules, application(func(r generated.TestAlertTargetRequestObject) string {
		return bodyString(r.Body, func(b *generated.TestAlertTargetJSONRequestBody) *string { return b.ApplicationId })
	})),
	"ListAlertDeliveries": userOp(permissionReadAlertDeliveries, filters(func(r generated.ListAlertDeliveriesRequestObject) filterSet {
		return filterSet{application: r.Params.ApplicationId, alertRule: r.Params.RuleId}
	})),

	"GetSystemSettings":      userOp(permissionReadProfile, unscoped),
	"UpdateSystemSettings":   userOp(permissionManageSystem, wholeOrganization),
	"GetSystemVersion":       userOp(permissionReadSettings, unscoped),
	"CleanupOperationalData": userOp(permissionManageSystem, wholeOrganization),
	"ListAuditLogs":          userOp(permissionReadAuditLogs, wholeOrganization),
	"ExportAuditLogs":        userOp(permissionReadAuditLogs, wholeOrganization),
}

// authorize enforces the registry entry of each strict operation before its
// handler runs. A resource outside an app-scoped user's applications answers
// 404 to a read, so its existence stays hidden, and 403 to a write. A write
// refused for either reason, scope or a missing capability, is also recorded
// as an access.denied audit entry.
func (s *Server) authorize(next generated.StrictHandlerFunc, name string) generated.StrictHandlerFunc {
	op, known := operations[name]
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		switch {
		case !known:
			return nil, control.ErrForbidden
		case op.principal == principalPublic:
			return next(ctx, w, r, request)
		case op.principal == principalAgent:
			if !isAgentClient(ctx) {
				return nil, control.ErrForbidden
			}
			return next(ctx, w, r, request)
		}
		caller := userFromContext(ctx)
		if caller.ID == "" {
			return nil, control.ErrForbidden
		}
		a := &access{store: s.store, user: caller, scope: entitlementScope(ctx), read: r.Method == http.MethodGet || op.reads}
		if !userHasPermission(caller, op.permission) {
			if a.read {
				return nil, control.ErrForbidden
			}
			return nil, s.denyWrite(ctx, caller, name)
		}
		if a.scope != nil {
			ctx = tenancy.WithScope(ctx, a.scope)
		}
		if err := op.scope.check(ctx, a, request); err != nil {
			if !errors.Is(err, errOutOfScope) {
				return nil, err
			}
			if a.read {
				return nil, control.ErrNotFound
			}
			return nil, s.denyWrite(ctx, caller, name)
		}
		response, err := next(ctx, w, r, request)
		// Stores refuse some writes on their own (a rule moved to another
		// application); those are audited like a refusal here.
		if !a.read && a.scope != nil && errors.Is(err, control.ErrForbidden) {
			return nil, s.denyWrite(ctx, caller, name)
		}
		return response, err
	}
}

func (s *Server) denyWrite(ctx context.Context, caller control.User, operation string) error {
	if err := s.store.RecordAuditLog(ctx, caller.ID, "access.denied", operation, nil); err != nil {
		return err
	}
	return control.ErrForbidden
}

// entitlementScope is the set of applications a user may see; nil is every
// application. Administrators always see every application.
func entitlementScope(ctx context.Context) tenancy.Scope {
	caller := userFromContext(ctx)
	if slices.Contains(caller.Roles, control.RoleAdmin) {
		return nil
	}
	return caller.AllowedApplicationIDs
}

// access is the caller as the scope rules see it.
type access struct {
	store control.Store
	user  control.User
	scope tenancy.Scope // nil: every application
	read  bool
}

// errOutOfScope reports a resource outside the caller's applications. It
// never leaves authorize, which turns it into 404 or 403.
var errOutOfScope = errors.New("resource outside the caller's applications")

// A scopeRule matches the resource an operation touches against the
// caller's applications, with primary-key lookups only. request is the strict
// request object the rule reads, nil when it reads none.
type scopeRule struct {
	name    string
	request reflect.Type
	check   func(ctx context.Context, a *access, request any) error
}

func typedRule[R any](name string, check func(ctx context.Context, a *access, request R) error) scopeRule {
	return scopeRule{name: name, request: reflect.TypeFor[R](), check: func(ctx context.Context, a *access, request any) error {
		return check(ctx, a, request.(R))
	}}
}

var (
	// unscoped operations touch no single application: they return only what
	// the caller's scope allows (lists, their own profile) or nothing
	// application-specific at all.
	unscoped = scopeRule{name: "unscoped", check: func(context.Context, *access, any) error { return nil }}

	// wholeOrganization operations act on the organization itself and need
	// access to every application.
	wholeOrganization = scopeRule{name: "organization", check: func(_ context.Context, a *access, _ any) error {
		if a.scope != nil {
			return errOutOfScope
		}
		return nil
	}}

	// administrators operations change another user's account.
	administrators = scopeRule{name: "administrators", check: func(_ context.Context, a *access, _ any) error {
		if !slices.Contains(a.user.Roles, control.RoleAdmin) {
			return errOutOfScope
		}
		return nil
	}}
)

// application authorizes the application an operation acts on, named by its
// path or by the body. An empty id names the organization, which needs
// access to every application.
func application[R any](id func(R) string) scopeRule {
	return typedRule("application", func(_ context.Context, a *access, request R) error {
		if !a.scope.Allows(id(request)) {
			return errOutOfScope
		}
		return nil
	})
}

// filterSet holds the id filters of a read: the resources it is narrowed to.
type filterSet struct {
	application, environment *string
	agent, alertRule, policy *string
}

// filters authorizes the id filters of a read. An environment narrows an
// application, so it needs one and must belong to it. A filter naming a
// resource the caller cannot see hides like that resource; without filters
// the operation returns only what the caller's scope allows.
func filters[R any](named func(R) filterSet) scopeRule {
	return typedRule("filters", func(ctx context.Context, a *access, request R) error {
		f := named(request)
		if err := f.check(); err != nil {
			return err
		}
		if err := a.environmentReference(ctx, stringFromPointer(f.application), stringFromPointer(f.environment), "/application_id", "/environment_id"); err != nil {
			return err
		}
		if a.scope == nil {
			return nil
		}
		if err := a.ownedByScope(ctx, control.ResourceAgent, optionalID(stringFromPointer(f.agent))); err != nil {
			return err
		}
		if id := stringFromPointer(f.alertRule); id != "" {
			if err := a.visibleAlertRule(ctx, id); err != nil {
				return err
			}
		}
		if policyID := stringFromPointer(f.policy); policyID != "" {
			_, err := a.visiblePolicy(ctx, policyID)
			return err
		}
		return nil
	})
}

// check refuses a filter that holds whitespace, which no id does, for every
// caller alike. The filter is authorized as written and the read uses it as
// written, so no padded spelling can pass one check and mean another id.
func (f filterSet) check() error {
	for _, filter := range []struct {
		path  string
		value *string
	}{
		{"/application_id", f.application}, {"/environment_id", f.environment}, {"/agent_id", f.agent}, {"/rule_id", f.alertRule}, {"/policy_id", f.policy},
	} {
		if strings.IndexFunc(stringFromPointer(filter.value), unicode.IsSpace) >= 0 {
			return control.InvalidField(filter.path, control.FieldInvalidFormat, "must not contain whitespace")
		}
	}
	return nil
}

// environment authorizes an environment addressed by its application's path.
// An environment of another application does not exist at that path.
func environment[R any](ids func(R) (string, string)) scopeRule {
	return typedRule("environment", func(ctx context.Context, a *access, request R) error {
		appID, envID := ids(request)
		if !a.scope.Allows(appID) {
			return errOutOfScope
		}
		owners, err := a.store.ResourceOwners(ctx, control.ResourceEnvironment, []string{envID})
		if err != nil {
			return err
		}
		if owner, ok := owners[envID]; !ok || owner != appID {
			return control.ErrNotFound
		}
		return nil
	})
}

// assignment authorizes a policy assignment: its scope (the organization,
// one application, or one environment of an application) and the policy it
// names, which must be visible to the caller.
func assignment[R any](reference func(R) (*generated.PolicyScope, *string)) scopeRule {
	return typedRule("assignment", func(ctx context.Context, a *access, request R) error {
		target, policyID := reference(request)
		if target == nil {
			return nil
		}
		if err := a.assignmentScope(ctx, *target); err != nil {
			return err
		}
		if id := stringFromPointer(policyID); id != "" && a.scope != nil {
			_, err := a.visiblePolicy(ctx, id)
			return err
		}
		return nil
	})
}

func (a *access) assignmentScope(ctx context.Context, target generated.PolicyScope) error {
	appID, envID := stringFromPointer(target.ApplicationId), stringFromPointer(target.EnvironmentId)
	switch target.Kind {
	case generated.ScopeKindOrganization:
		return wholeOrganization.check(ctx, a, nil)
	case generated.ScopeKindApplication:
		if appID == "" {
			return control.InvalidField("/scope/application_id", control.FieldRequired, "is required")
		}
		return a.environmentReference(ctx, appID, "", "/scope/application_id", "/scope/environment_id")
	case generated.ScopeKindEnvironment:
		if envID == "" {
			return control.InvalidField("/scope/environment_id", control.FieldRequired, "is required")
		}
		return a.environmentReference(ctx, appID, envID, "/scope/application_id", "/scope/environment_id")
	default:
		return control.InvalidField("/scope/kind", control.FieldInvalidFormat, "must be organization, application or environment")
	}
}

// owned authorizes resources by id through the application that owns each.
// The set is authorized as a whole: one id that is missing or outside the
// caller's applications refuses the request before anything changes. An
// organization-owned resource (an alert rule without an application) needs
// access to every application.
func owned[R any](kind control.ResourceKind, ids func(R) []string) scopeRule {
	return typedRule(string(kind), func(ctx context.Context, a *access, request R) error {
		if a.scope == nil {
			return nil
		}
		return a.ownedByScope(ctx, kind, ids(request))
	})
}

// policy authorizes a policy by id. Organization policies are readable by
// every user and changed only by users with access to every application.
func policy[R any](id func(R) string) scopeRule {
	return typedRule("policy", func(ctx context.Context, a *access, request R) error {
		if a.scope == nil {
			return nil
		}
		owner, err := a.visiblePolicy(ctx, id(request))
		if err != nil {
			return err
		}
		if owner == "" && !a.read {
			return errOutOfScope
		}
		return nil
	})
}

// visiblePolicy authorizes an app-scoped caller's reference to a policy: one
// the organization owns is visible to every user, one an application owns to
// users of that application. It returns the owning application, "" for the
// organization.
func (a *access) visiblePolicy(ctx context.Context, policyID string) (string, error) {
	owners, err := a.store.ResourceOwners(ctx, control.ResourcePolicy, []string{policyID})
	if err != nil {
		return "", err
	}
	owner, ok := owners[policyID]
	if !ok || (owner != "" && !a.scope.Allows(owner)) {
		return "", errOutOfScope
	}
	return owner, nil
}

func (a *access) ownedByScope(ctx context.Context, kind control.ResourceKind, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	owners, err := a.store.ResourceOwners(ctx, kind, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if owner, ok := owners[id]; !ok || !a.scope.Allows(owner) {
			return errOutOfScope
		}
	}
	return nil
}

// environmentReference authorizes an application, and an environment of it
// when one is named, referenced by the request members at appPath and envPath.
// The application is checked first, so an app-scoped user cannot probe the
// environments of an application they cannot see.
func (a *access) environmentReference(ctx context.Context, appID string, envID string, appPath string, envPath string) error {
	if envID != "" && appID == "" {
		return control.InvalidField(appPath, control.FieldRequired, "is required with "+control.FieldName(envPath))
	}
	if appID != "" && !a.scope.Allows(appID) {
		return errOutOfScope
	}
	if envID == "" {
		return nil
	}
	owners, err := a.store.ResourceOwners(ctx, control.ResourceEnvironment, []string{envID})
	if err != nil {
		return err
	}
	if owner, ok := owners[envID]; !ok || owner != appID {
		return control.InvalidField(envPath, control.FieldNotFound, "does not name an environment of this application")
	}
	return nil
}

func bodyString[B any](body *B, member func(*B) *string) string {
	if body == nil {
		return ""
	}
	return stringFromPointer(member(body))
}

func bodyIDs[B any](body *B, member func(*B) []string) []string {
	if body == nil {
		return nil
	}
	return member(body)
}

func optionalID(id string) []string {
	if id == "" {
		return nil
	}
	return []string{id}
}

// capabilities lists the permissions a user holds, in the matrix's order, so
// the console shows what the caller may do instead of guessing.
func capabilities(caller control.User) []generated.Capability {
	held := make([]generated.Capability, 0, len(permissions))
	for _, p := range permissions {
		if userHasPermission(caller, p) {
			held = append(held, generated.Capability(p))
		}
	}
	return held
}
