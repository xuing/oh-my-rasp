package httpapi

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

func entitlementScope(ctx context.Context) tenancy.Scope {
	user := userFromContext(ctx)
	if slices.Contains(user.Roles, control.RoleAdmin) {
		return nil
	}
	return user.AllowedApplicationIDs
}

func (s *strictServer) visibleApplications(ctx context.Context) ([]control.Application, error) {
	apps, err := s.server.store.ListApplications(ctx)
	scope := entitlementScope(ctx)
	if err != nil || scope == nil {
		return apps, err
	}
	visible := make([]control.Application, 0, len(apps))
	for _, app := range apps {
		if scope.Allows(app.ID) {
			visible = append(visible, app)
		}
	}
	return visible, nil
}

func (s *strictServer) visiblePolicies(ctx context.Context) ([]control.PolicySet, error) {
	policies, err := s.server.store.ListPolicies(ctx)
	scope := entitlementScope(ctx)
	if err != nil || scope == nil {
		return policies, err
	}
	visible := make([]control.PolicySet, 0, len(policies))
	for _, policy := range policies {
		if policy.ApplicationID == "" || scope.Allows(policy.ApplicationID) {
			visible = append(visible, policy)
		}
	}
	return visible, nil
}

func (s *Server) tenantHandler(options generated.StrictHTTPServerOptions) generated.ServerInterface {
	return generated.NewStrictHandlerWithOptions(&strictServer{server: s}, []generated.StrictMiddlewareFunc{s.checkEntitlement}, options)
}

func (s *Server) checkEntitlement(next generated.StrictHandlerFunc, operation string) generated.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		if scope := entitlementScope(ctx); scope != nil {
			ctx = tenancy.WithScope(ctx, scope)
			err := s.authorizeScope(ctx, scope, r, request, operation)
			if err != nil {
				if r.Method != http.MethodGet && (errors.Is(err, control.ErrForbidden) || errors.Is(err, control.ErrNotFound)) {
					if auditErr := s.store.RecordAuditLog(ctx, userFromContext(ctx).ID, "access.denied", operation, nil); auditErr != nil {
						return nil, auditErr
					}
				}
				return nil, err
			}
		}
		resp, err := next(ctx, w, r, request)
		if r.Method != http.MethodGet && entitlementScope(ctx) != nil && errors.Is(err, control.ErrForbidden) {
			if auditErr := s.store.RecordAuditLog(ctx, userFromContext(ctx).ID, "access.denied", operation, nil); auditErr != nil {
				return nil, auditErr
			}
		}
		return resp, err
	}
}

func (s *Server) authorizeScope(ctx context.Context, scope tenancy.Scope, r *http.Request, request any, operation string) error {
	if app := r.URL.Query().Get("application_id"); app != "" && !scope.Allows(app) {
		return control.ErrForbidden
	}
	if app := chi.URLParam(r, "appID"); app != "" {
		if scope.Allows(app) {
			return nil
		}
		return control.ErrForbidden
	}
	if policyID := chi.URLParam(r, "policyID"); policyID != "" {
		policies, err := s.store.ListPolicies(ctx)
		if err != nil {
			return err
		}
		for _, p := range policies {
			if p.ID == policyID && scope.Allows(p.ApplicationID) && p.ApplicationID != "" {
				if rollout, ok := request.(generated.PostApiV1PoliciesPolicyIDRolloutRequestObject); ok &&
					(rollout.Body == nil || stringFromPointer(rollout.Body.ApplicationId) != p.ApplicationID) {
					return control.ErrForbidden
				}
				return nil
			}
		}
		return control.ErrForbidden
	}
	if id := chi.URLParam(r, "agentID"); id != "" {
		return s.authorizeAgents(ctx, scope, []string{id})
	}
	switch req := request.(type) {
	case generated.PostApiV1AlertRulesRequestObject:
		if req.Body != nil && scope.Allows(stringFromPointer(req.Body.ApplicationId)) {
			return nil
		}
	case generated.PutApiV1AlertRulesAlertRuleIDRequestObject:
		if req.Body != nil && scope.Allows(stringFromPointer(req.Body.ApplicationId)) {
			return nil
		}
	case generated.PostApiV1PoliciesRequestObject:
		if req.Body != nil && scope.Allows(stringFromPointer(req.Body.ApplicationId)) {
			return nil
		}
	case generated.PostApiV1AgentsBatchDeleteRequestObject:
		if req.Body != nil {
			return s.authorizeAgents(ctx, scope, req.Body.Ids)
		}
	case generated.PostApiV1EventsRecycleBinDeleteRequestObject:
		if req.Body != nil {
			return s.authorizeEvents(ctx, scope, req.Body.Ids)
		}
	case generated.PostApiV1EventsRecycleBinRestoreRequestObject:
		if req.Body != nil {
			return s.authorizeEvents(ctx, scope, req.Body.Ids)
		}
	case generated.PostApiV1EventsRecycleBinPurgeRequestObject:
		if req.Body != nil {
			return s.authorizeEvents(ctx, scope, req.Body.Ids)
		}
	default:
		// Each listing below applies its scope before pagination or aggregation.
		// Organization administration and future operations require an explicit access decision.
		switch operation {
		case "GetApiV1Me", "PostApiV1AuthLogout", "GetApiV1Applications", "GetApiV1ApplicationsExport",
			"GetApiV1Agents", "GetApiV1Policies", "GetApiV1PoliciesAlgorithms", "PostApiV1PoliciesTest", "PostApiV1PoliciesValidate",
			"GetApiV1EventsAttack", "GetApiV1EventsHook", "GetApiV1EventsPerformance", "GetApiV1EventsCrash", "GetApiV1EventsError",
			"GetApiV1EventsRecycleBin", "PostApiV1EventsEventIdExportCase", "GetApiV1Dependencies", "GetApiV1DependenciesExport",
			"GetApiV1DependenciesSummary", "GetApiV1BaselineFindings", "GetApiV1AnalyticsOverview", "GetApiV1AnalyticsObservability",
			"GetApiV1SystemVersion", "GetApiV1SystemEdition", "GetApiV1AlertRules", "GetApiV1AlertDeliveries":
			return nil
		}
	}
	return control.ErrForbidden
}

func (s *Server) authorizeAgents(ctx context.Context, scope tenancy.Scope, ids []string) error {
	agents, err := s.store.ListAgents(ctx, control.AgentQuery{Scope: scope})
	if err != nil {
		return err
	}
	visible := make(map[string]bool, len(agents))
	for _, agent := range agents {
		visible[agent.ID] = true
	}
	for _, id := range control.NormalizeAgentIDs(ids) {
		if !visible[id] {
			return control.ErrForbidden
		}
	}
	return nil
}

func (s *Server) authorizeEvents(ctx context.Context, scope tenancy.Scope, requested []string) error {
	ids, err := control.NormalizeEventRecycleBinIDs(requested)
	if err != nil {
		return err
	}
	for _, id := range ids {
		events, err := s.store.ListEvents(ctx, control.SecurityEventQuery{Scope: scope, ID: id, IncludeDeleted: true, Limit: 1})
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return control.ErrForbidden
		}
	}
	return nil
}
