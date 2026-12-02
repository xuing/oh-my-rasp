package httpapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

type Server struct {
	store           control.Store
	logger          *slog.Logger
	rateLimiter     RateLimiter
	rateLimit       int64
	rateLimitWindow time.Duration
	trustedProxies  []netip.Prefix
	metrics         *metricsRecorder
	now             func() time.Time
	metricsToken    string
	metricsCacheTTL time.Duration
	loginThrottle   *loginThrottle
}

type RateLimiter interface {
	Allow(ctx context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error)
}

func NewServer(store control.Store, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		store:           store,
		logger:          logger,
		metrics:         newMetricsRecorder(),
		now:             time.Now,
		metricsCacheTTL: 10 * time.Second,
		loginThrottle:   newLoginThrottle(defaultLoginMaxFailures, defaultLoginLockout),
	}
}

func (s *Server) WithRateLimiter(limiter RateLimiter, limit int64, window time.Duration) *Server {
	s.rateLimiter = limiter
	s.rateLimit = limit
	s.rateLimitWindow = window
	return s
}

// WithLoginThrottleStore configures a distributed backing store (such as Valkey)
// for login failure throttling. When nil, the bounded in-memory throttle is used.
func (s *Server) WithLoginThrottleStore(store LoginThrottleStore) *Server {
	if s.loginThrottle == nil {
		s.loginThrottle = newLoginThrottle(defaultLoginMaxFailures, defaultLoginLockout)
	}
	s.loginThrottle.store = store
	return s
}

// WithTrustedProxies configures the CIDRs/IPs allowed to supply forwarded client
// IP headers (X-Forwarded-For, X-Real-IP). When empty, forwarded headers are
// ignored and direct RemoteAddr is always used.
func (s *Server) WithTrustedProxies(prefixes []netip.Prefix) *Server {
	s.trustedProxies = append([]netip.Prefix(nil), prefixes...)
	return s
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDRs
// (such as "10.0.0.0/8,127.0.0.1,::1") into normalized prefixes.
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", token, err)
			}
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() {
				bits -= 96
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", token, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

// WithMetricsToken gates the /metrics endpoint behind a bearer token. When the
// token is empty anonymous scrapes are available only without restricted operators.
func (s *Server) WithMetricsToken(token string) *Server {
	s.metricsToken = strings.TrimSpace(token)
	return s
}

// WithMetricsCacheTTL overrides how long a rendered /metrics response is reused
// before the expensive store queries run again. A non-positive TTL disables
// caching.
func (s *Server) WithMetricsCacheTTL(ttl time.Duration) *Server {
	s.metricsCacheTTL = ttl
	return s
}

type eventQueryParameterSet generated.GetApiV1EventsAttackParams
type dependencyQueryParameterSet generated.GetApiV1DependenciesParams
type baselineFindingQueryParameterSet generated.GetApiV1BaselineFindingsParams

func agentQueryParams(r *http.Request) generated.GetApiV1AgentsParams {
	values := r.URL.Query()
	return generated.GetApiV1AgentsParams{
		ApplicationId: optionalString(values.Get("application_id")),
		EnvironmentId: optionalString(values.Get("environment_id")),
	}
}

func dependencySummaryQueryParams(r *http.Request) generated.GetApiV1DependenciesSummaryParams {
	values := r.URL.Query()
	return generated.GetApiV1DependenciesSummaryParams{
		ApplicationId: optionalString(values.Get("application_id")),
		AgentId:       optionalString(values.Get("agent_id")),
	}
}

func overviewQueryParams(r *http.Request) generated.GetApiV1AnalyticsOverviewParams {
	values := r.URL.Query()
	return generated.GetApiV1AnalyticsOverviewParams{
		ApplicationId: optionalString(values.Get("application_id")),
		EnvironmentId: optionalString(values.Get("environment_id")),
	}
}

func alertRuleQueryParams(r *http.Request) generated.GetApiV1AlertRulesParams {
	return generated.GetApiV1AlertRulesParams{
		ApplicationId: optionalString(r.URL.Query().Get("application_id")),
	}
}

func alertDeliveryQueryParams(r *http.Request) generated.GetApiV1AlertDeliveriesParams {
	return generated.GetApiV1AlertDeliveriesParams{
		ApplicationId: optionalString(r.URL.Query().Get("application_id")),
	}
}

func userQueryParams(r *http.Request) (generated.GetApiV1UsersParams, error) {
	values := r.URL.Query()
	role, err := userRoleQueryParam(values.Get("role"))
	if err != nil {
		return generated.GetApiV1UsersParams{}, err
	}
	status, err := userStatusQueryParam(values.Get("status"))
	if err != nil {
		return generated.GetApiV1UsersParams{}, err
	}
	return generated.GetApiV1UsersParams{
		Search: optionalString(values.Get("search")),
		Role:   role,
		Status: status,
	}, nil
}

func eventQueryParams(r *http.Request) (eventQueryParameterSet, error) {
	values := r.URL.Query()
	occurredAfter, err := eventTimeQueryParam(values.Get("occurred_after"), "occurred_after")
	if err != nil {
		return eventQueryParameterSet{}, err
	}
	occurredBefore, err := eventTimeQueryParam(values.Get("occurred_before"), "occurred_before")
	if err != nil {
		return eventQueryParameterSet{}, err
	}
	limit, err := eventLimitQueryParam(values.Get("limit"))
	if err != nil {
		return eventQueryParameterSet{}, err
	}
	return eventQueryParameterSet{
		ApplicationId:  optionalString(values.Get("application_id")),
		EnvironmentId:  optionalString(values.Get("environment_id")),
		AgentId:        optionalString(values.Get("agent_id")),
		PolicyId:       optionalString(values.Get("policy_id")),
		Severity:       optionalString(values.Get("severity")),
		Hook:           optionalString(values.Get("hook")),
		OccurredAfter:  occurredAfter,
		OccurredBefore: occurredBefore,
		Limit:          limit,
	}, nil
}

func dependencyQueryParams(r *http.Request) (dependencyQueryParameterSet, error) {
	values := r.URL.Query()
	observedAfter, err := eventTimeQueryParam(values.Get("observed_after"), "observed_after")
	if err != nil {
		return dependencyQueryParameterSet{}, err
	}
	observedBefore, err := eventTimeQueryParam(values.Get("observed_before"), "observed_before")
	if err != nil {
		return dependencyQueryParameterSet{}, err
	}
	limit, err := eventLimitQueryParam(values.Get("limit"))
	if err != nil {
		return dependencyQueryParameterSet{}, err
	}
	vulnerabilitySeverity, err := dependencyVulnerabilitySeverityQueryParam(values.Get("vulnerability_severity"))
	if err != nil {
		return dependencyQueryParameterSet{}, err
	}
	return dependencyQueryParameterSet{
		ApplicationId:         optionalString(values.Get("application_id")),
		AgentId:               optionalString(values.Get("agent_id")),
		Name:                  optionalString(values.Get("name")),
		Ecosystem:             optionalString(values.Get("ecosystem")),
		VulnerabilitySeverity: vulnerabilitySeverity,
		ObservedAfter:         observedAfter,
		ObservedBefore:        observedBefore,
		Limit:                 limit,
	}, nil
}

func baselineFindingQueryParams(r *http.Request) (baselineFindingQueryParameterSet, error) {
	values := r.URL.Query()
	observedAfter, err := eventTimeQueryParam(values.Get("observed_after"), "observed_after")
	if err != nil {
		return baselineFindingQueryParameterSet{}, err
	}
	observedBefore, err := eventTimeQueryParam(values.Get("observed_before"), "observed_before")
	if err != nil {
		return baselineFindingQueryParameterSet{}, err
	}
	limit, err := eventLimitQueryParam(values.Get("limit"))
	if err != nil {
		return baselineFindingQueryParameterSet{}, err
	}
	severity, err := baselineSeverityQueryParam(values.Get("severity"))
	if err != nil {
		return baselineFindingQueryParameterSet{}, err
	}
	status, err := baselineStatusQueryParam(values.Get("status"))
	if err != nil {
		return baselineFindingQueryParameterSet{}, err
	}
	return baselineFindingQueryParameterSet{
		ApplicationId:  optionalString(values.Get("application_id")),
		EnvironmentId:  optionalString(values.Get("environment_id")),
		AgentId:        optionalString(values.Get("agent_id")),
		Severity:       severity,
		Status:         status,
		Category:       optionalString(values.Get("category")),
		ObservedAfter:  observedAfter,
		ObservedBefore: observedBefore,
		Limit:          limit,
	}, nil
}

func eventRecycleBinQueryParams(r *http.Request) (generated.GetApiV1EventsRecycleBinParams, error) {
	values := r.URL.Query()
	occurredAfter, err := eventTimeQueryParam(values.Get("occurred_after"), "occurred_after")
	if err != nil {
		return generated.GetApiV1EventsRecycleBinParams{}, err
	}
	occurredBefore, err := eventTimeQueryParam(values.Get("occurred_before"), "occurred_before")
	if err != nil {
		return generated.GetApiV1EventsRecycleBinParams{}, err
	}
	limit, err := eventLimitQueryParam(values.Get("limit"))
	if err != nil {
		return generated.GetApiV1EventsRecycleBinParams{}, err
	}
	eventType, err := eventTypeQueryParam(values.Get("type"))
	if err != nil {
		return generated.GetApiV1EventsRecycleBinParams{}, err
	}
	return generated.GetApiV1EventsRecycleBinParams{
		Type:           eventType,
		ApplicationId:  optionalString(values.Get("application_id")),
		EnvironmentId:  optionalString(values.Get("environment_id")),
		AgentId:        optionalString(values.Get("agent_id")),
		PolicyId:       optionalString(values.Get("policy_id")),
		Severity:       optionalString(values.Get("severity")),
		Hook:           optionalString(values.Get("hook")),
		OccurredAfter:  occurredAfter,
		OccurredBefore: occurredBefore,
		Limit:          limit,
	}, nil
}

func eventTimeQueryParam(raw string, name string) (*time.Time, error) {
	if raw == "" {
		return nil, nil
	}
	value, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s must be RFC3339", control.ErrInvalid, name)
	}
	return &value, nil
}

func eventLimitQueryParam(raw string) (*int, error) {
	if raw == "" {
		return nil, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 || value > 1000 {
		return nil, fmt.Errorf("%w: limit must be between 1 and 1000", control.ErrInvalid)
	}
	return &value, nil
}

func eventTypeQueryParam(raw string) (*generated.GetApiV1EventsRecycleBinParamsType, error) {
	if raw == "" {
		return nil, nil
	}
	value := generated.GetApiV1EventsRecycleBinParamsType(strings.ToLower(strings.TrimSpace(raw)))
	if !value.Valid() {
		return nil, fmt.Errorf("%w: type must be one of attack, hook, performance, crash, error", control.ErrInvalid)
	}
	return &value, nil
}

func userRoleQueryParam(raw string) (*generated.GetApiV1UsersParamsRole, error) {
	if raw == "" {
		return nil, nil
	}
	value := generated.GetApiV1UsersParamsRole(strings.ToLower(strings.TrimSpace(raw)))
	if !value.Valid() {
		return nil, fmt.Errorf("%w: role must be one of admin, security_engineer, viewer", control.ErrInvalid)
	}
	return &value, nil
}

func userStatusQueryParam(raw string) (*generated.GetApiV1UsersParamsStatus, error) {
	if raw == "" {
		return nil, nil
	}
	value := generated.GetApiV1UsersParamsStatus(strings.ToLower(strings.TrimSpace(raw)))
	if !value.Valid() {
		return nil, fmt.Errorf("%w: status must be one of active, disabled", control.ErrInvalid)
	}
	return &value, nil
}

func dependencyVulnerabilitySeverityQueryParam(raw string) (*generated.GetApiV1DependenciesParamsVulnerabilitySeverity, error) {
	if raw == "" {
		return nil, nil
	}
	value := generated.GetApiV1DependenciesParamsVulnerabilitySeverity(strings.ToLower(strings.TrimSpace(raw)))
	if !value.Valid() {
		return nil, fmt.Errorf("%w: vulnerability_severity must be one of critical, high, medium, low", control.ErrInvalid)
	}
	return &value, nil
}

func baselineSeverityQueryParam(raw string) (*generated.GetApiV1BaselineFindingsParamsSeverity, error) {
	if raw == "" {
		return nil, nil
	}
	value := generated.GetApiV1BaselineFindingsParamsSeverity(strings.ToLower(strings.TrimSpace(raw)))
	if !value.Valid() {
		return nil, fmt.Errorf("%w: severity must be one of critical, high, medium, low, info", control.ErrInvalid)
	}
	return &value, nil
}

func baselineStatusQueryParam(raw string) (*generated.GetApiV1BaselineFindingsParamsStatus, error) {
	if raw == "" {
		return nil, nil
	}
	value := generated.GetApiV1BaselineFindingsParamsStatus(strings.ToLower(strings.TrimSpace(raw)))
	if !value.Valid() {
		return nil, fmt.Errorf("%w: status must be one of failed, warning, passed, suppressed", control.ErrInvalid)
	}
	return &value, nil
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (s *Server) Routes() http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.RequestID)
	router.Use(s.logRequests)
	router.Use(middleware.Recoverer)

	strict := s.openAPIStrictHandler()

	router.Get("/healthz", strict.GetHealthz)
	router.Get("/readyz", s.handleReadyz)

	router.Group(func(limited chi.Router) {
		limited.Use(s.limitByClientIP)
		limited.Get("/v1/version", strict.GetV1Version)
		limited.Get("/metrics", s.handleMetrics)
	})

	router.Route("/api/v1", func(api chi.Router) {
		api.With(s.limitByClientIP).Post("/auth/login", s.throttleLogin(strict.PostApiV1AuthLogin))

		api.Group(func(private chi.Router) {
			private.Use(s.limitByClientIP)
			private.Use(s.requireAuthenticatedUser)
			private.Use(s.limitAuthenticatedUser)
			private.With(s.requirePermission(permissionReadProfile)).Post("/auth/logout", strict.PostApiV1AuthLogout)
			private.With(s.requirePermission(permissionReadProfile)).Get("/me", strict.GetApiV1Me)
			private.With(s.requirePermission(permissionReadApplications)).Get("/applications", strict.GetApiV1Applications)
			private.With(s.requirePermission(permissionReadApplications)).Get("/applications/export", strict.GetApiV1ApplicationsExport)
			private.With(s.requirePermission(permissionReadAgents)).Get("/agents", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1Agents(w, r, agentQueryParams(r))
			})
			private.With(s.requirePermission(permissionManageAgents)).Post("/agents/batch-delete", strict.PostApiV1AgentsBatchDelete)
			private.With(s.requirePermission(permissionReadPolicies)).Get("/policies", strict.GetApiV1Policies)
			private.With(s.requirePermission(permissionReadPolicies)).Get("/policies/algorithms", strict.GetApiV1PoliciesAlgorithms)
			private.With(s.requirePermission(permissionReadEvents)).Get("/events/attack", func(w http.ResponseWriter, r *http.Request) {
				params, err := eventQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1EventsAttack(w, r, generated.GetApiV1EventsAttackParams(params))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/events/hook", func(w http.ResponseWriter, r *http.Request) {
				params, err := eventQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1EventsHook(w, r, generated.GetApiV1EventsHookParams(params))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/events/performance", func(w http.ResponseWriter, r *http.Request) {
				params, err := eventQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1EventsPerformance(w, r, generated.GetApiV1EventsPerformanceParams(params))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/events/crash", func(w http.ResponseWriter, r *http.Request) {
				params, err := eventQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1EventsCrash(w, r, generated.GetApiV1EventsCrashParams(params))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/events/error", func(w http.ResponseWriter, r *http.Request) {
				params, err := eventQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1EventsError(w, r, generated.GetApiV1EventsErrorParams(params))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/events/recycle-bin", func(w http.ResponseWriter, r *http.Request) {
				params, err := eventRecycleBinQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1EventsRecycleBin(w, r, params)
			})
			private.With(s.requirePermission(permissionReadEvents)).Post("/events/{event_id}/export-case", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsEventIdExportCase(w, r, chi.URLParam(r, "event_id"))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/dependencies", func(w http.ResponseWriter, r *http.Request) {
				params, err := dependencyQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1Dependencies(w, r, generated.GetApiV1DependenciesParams(params))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/dependencies/export", strict.GetApiV1DependenciesExport)
			private.With(s.requirePermission(permissionReadEvents)).Get("/dependencies/summary", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1DependenciesSummary(w, r, dependencySummaryQueryParams(r))
			})
			private.With(s.requirePermission(permissionReadEvents)).Get("/baseline-findings", func(w http.ResponseWriter, r *http.Request) {
				params, err := baselineFindingQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1BaselineFindings(w, r, generated.GetApiV1BaselineFindingsParams(params))
			})
			private.With(s.requirePermission(permissionReadAnalytics)).Get("/analytics/overview", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1AnalyticsOverview(w, r, overviewQueryParams(r))
			})
			private.With(s.requirePermission(permissionReadAnalytics)).Get("/analytics/observability", func(w http.ResponseWriter, r *http.Request) {
				params := generated.GetApiV1AnalyticsObservabilityParams{}
				if applicationID := r.URL.Query().Get("application_id"); applicationID != "" {
					params.ApplicationId = &applicationID
				}
				if policyID := r.URL.Query().Get("policy_id"); policyID != "" {
					params.PolicyId = &policyID
				}
				strict.GetApiV1AnalyticsObservability(w, r, params)
			})
			private.With(s.requirePermission(permissionReadSettings)).Get("/system-settings", strict.GetApiV1SystemSettings)
			private.With(s.requirePermission(permissionReadSettings)).Get("/system/edition", strict.GetApiV1SystemEdition)
			private.With(s.requirePermission(permissionReadSettings)).Get("/system/version", strict.GetApiV1SystemVersion)
			private.With(s.requirePermission(permissionReadSettings)).Get("/applications/{appID}/settings", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1ApplicationsAppIDSettings(w, r, chi.URLParam(r, "appID"))
			})
			private.With(s.requirePermission(permissionReadSettings)).Get("/applications/{appID}/environments/{envID}/settings", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1ApplicationsAppIDEnvironmentsEnvIDSettings(w, r, chi.URLParam(r, "appID"), chi.URLParam(r, "envID"))
			})
			private.With(s.requirePermission(permissionReadAlertRules)).Get("/alert-rules", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1AlertRules(w, r, alertRuleQueryParams(r))
			})
			private.With(s.requirePermission(permissionReadAlertDeliveries)).Get("/alert-deliveries", func(w http.ResponseWriter, r *http.Request) {
				strict.GetApiV1AlertDeliveries(w, r, alertDeliveryQueryParams(r))
			})
			private.With(s.requirePermission(permissionReadAuditLogs)).Get("/audit-logs", strict.GetApiV1AuditLogs)
			private.With(s.requirePermission(permissionReadUsers)).Get("/users", func(w http.ResponseWriter, r *http.Request) {
				params, err := userQueryParams(r)
				if err != nil {
					s.writeError(w, err)
					return
				}
				strict.GetApiV1Users(w, r, params)
			})
			private.With(s.requirePermission(permissionManageUsers)).Post("/users", strict.PostApiV1Users)
			private.With(s.requirePermission(permissionManageUsers)).Put("/users/{userID}", func(w http.ResponseWriter, r *http.Request) {
				strict.PutApiV1UsersUserID(w, r, chi.URLParam(r, "userID"))
			})
			private.With(s.requirePermission(permissionManageApplications)).Post("/applications", strict.PostApiV1Applications)
			private.With(s.requirePermission(permissionManageApplications)).Delete("/applications/{appID}", func(w http.ResponseWriter, r *http.Request) {
				strict.DeleteApiV1ApplicationsAppID(w, r, chi.URLParam(r, "appID"))
			})
			private.With(s.requirePermission(permissionManageApplications)).Post("/applications/{appID}/environments", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1ApplicationsAppIDEnvironments(w, r, chi.URLParam(r, "appID"))
			})
			private.With(s.requirePermission(permissionManageApplications)).Post("/applications/{appID}/secret/rotate", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1ApplicationsAppIDSecretRotate(w, r, chi.URLParam(r, "appID"))
			})
			private.With(s.requirePermission(permissionManageAgents)).Delete("/agents/{agentID}", func(w http.ResponseWriter, r *http.Request) {
				strict.DeleteApiV1AgentsAgentID(w, r, chi.URLParam(r, "agentID"))
			})
			private.With(s.requirePermission(permissionManageAgents)).Put("/agents/{agentID}/alias", func(w http.ResponseWriter, r *http.Request) {
				strict.PutApiV1AgentsAgentIDAlias(w, r, chi.URLParam(r, "agentID"))
			})
			private.With(s.requirePermission(permissionManageAgents)).Post("/agents/{agentID}/ignore", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1AgentsAgentIDIgnore(w, r, chi.URLParam(r, "agentID"))
			})
			private.With(s.requirePermission(permissionManagePolicies)).Post("/policies", strict.PostApiV1Policies)
			private.With(s.requirePermission(permissionManagePolicies)).Post("/policies/{policyID}/versions", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1PoliciesPolicyIDVersions(w, r, chi.URLParam(r, "policyID"))
			})
			private.With(s.requirePermission(permissionManagePolicies)).Put("/policies/{policyID}/versions/{version}/rules", func(w http.ResponseWriter, r *http.Request) {
				version, err := strconv.Atoi(chi.URLParam(r, "version"))
				if err != nil || version <= 0 {
					s.writeError(w, control.ErrInvalid)
					return
				}
				strict.PutApiV1PoliciesPolicyIDVersionsVersionRules(w, r, chi.URLParam(r, "policyID"), version)
			})
			private.With(s.requirePermission(permissionManagePolicies)).Post("/policies/{policyID}/restore-default", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1PoliciesPolicyIDRestoreDefault(w, r, chi.URLParam(r, "policyID"))
			})
			private.With(s.requirePermission(permissionEvaluatePolicies)).Post("/policies/validate", strict.PostApiV1PoliciesValidate)
			private.With(s.requirePermission(permissionEvaluatePolicies)).Post("/policies/test", strict.PostApiV1PoliciesTest)
			private.With(s.requirePermission(permissionManagePolicies)).Post("/policies/{policyID}/rollout", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1PoliciesPolicyIDRollout(w, r, chi.URLParam(r, "policyID"))
			})
			private.With(s.requirePermission(permissionManagePolicies)).Post("/policies/{policyID}/rollback", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1PoliciesPolicyIDRollback(w, r, chi.URLParam(r, "policyID"))
			})
			private.With(s.requirePermission(permissionManageSettings)).Put("/system-settings/{key}", func(w http.ResponseWriter, r *http.Request) {
				strict.PutApiV1SystemSettingsKey(w, r, chi.URLParam(r, "key"))
			})
			private.With(s.requirePermission(permissionManageSettings)).Put("/applications/{appID}/settings", func(w http.ResponseWriter, r *http.Request) {
				strict.PutApiV1ApplicationsAppIDSettings(w, r, chi.URLParam(r, "appID"))
			})
			private.With(s.requirePermission(permissionManageSettings)).Delete("/applications/{appID}/settings/{key}", func(w http.ResponseWriter, r *http.Request) {
				strict.DeleteApiV1ApplicationsAppIDSettingsKey(w, r, chi.URLParam(r, "appID"), chi.URLParam(r, "key"))
			})
			private.With(s.requirePermission(permissionManageSettings)).Put("/applications/{appID}/environments/{envID}/settings", func(w http.ResponseWriter, r *http.Request) {
				strict.PutApiV1ApplicationsAppIDEnvironmentsEnvIDSettings(w, r, chi.URLParam(r, "appID"), chi.URLParam(r, "envID"))
			})
			private.With(s.requirePermission(permissionManageSettings)).Delete("/applications/{appID}/environments/{envID}/settings/{key}", func(w http.ResponseWriter, r *http.Request) {
				strict.DeleteApiV1ApplicationsAppIDEnvironmentsEnvIDSettingsKey(w, r, chi.URLParam(r, "appID"), chi.URLParam(r, "envID"), chi.URLParam(r, "key"))
			})
			private.With(s.requirePermission(permissionManageSettings)).Post("/maintenance/cleanup", strict.PostApiV1MaintenanceCleanup)
			private.With(s.requirePermission(permissionManageEvents)).Post("/events/recycle-bin/delete", strict.PostApiV1EventsRecycleBinDelete)
			private.With(s.requirePermission(permissionManageEvents)).Post("/events/recycle-bin/restore", strict.PostApiV1EventsRecycleBinRestore)
			private.With(s.requirePermission(permissionManageEvents)).Post("/events/recycle-bin/purge", strict.PostApiV1EventsRecycleBinPurge)
			private.With(s.requirePermission(permissionManageAlertRules)).Post("/alert-rules", strict.PostApiV1AlertRules)
			private.With(s.requirePermission(permissionManageAlertRules)).Put("/alert-rules/{alertRuleID}", func(w http.ResponseWriter, r *http.Request) {
				strict.PutApiV1AlertRulesAlertRuleID(w, r, chi.URLParam(r, "alertRuleID"))
			})
		})

		api.With(s.limitByClientIP, s.requireAuthenticatedApp, s.limitAuthenticatedApp).Post("/agents/register", func(w http.ResponseWriter, r *http.Request) {
			strict.PostApiV1AgentsRegister(w, r, generated.PostApiV1AgentsRegisterParams{
				XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
				XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
			})
		})
		api.With(s.limitByClientIP, s.requireAuthenticatedAgent, s.limitAuthenticatedAgent).Post("/agents/{agentID}/heartbeat", func(w http.ResponseWriter, r *http.Request) {
			strict.PostApiV1AgentsAgentIDHeartbeat(w, r, chi.URLParam(r, "agentID"), generated.PostApiV1AgentsAgentIDHeartbeatParams{
				XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
				XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
			})
		})
		api.With(s.limitByClientIP, s.requireAuthenticatedAgent, s.limitAuthenticatedAgent).Get("/agents/{agentID}/policy", func(w http.ResponseWriter, r *http.Request) {
			strict.GetApiV1AgentsAgentIDPolicy(w, r, chi.URLParam(r, "agentID"), generated.GetApiV1AgentsAgentIDPolicyParams{
				XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
				XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
			})
		})
		api.Group(func(ingest chi.Router) {
			ingest.Use(s.limitByClientIP)
			ingest.Use(s.requireAuthenticatedApp)
			ingest.Use(s.limitAuthenticatedApp)
			ingest.With(maxBodyBytes(2<<20)).Post("/events/batch", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsBatch(w, r, generated.PostApiV1EventsBatchParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.With(maxBodyBytes(2<<20)).Post("/telemetry/rule-overhead", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1TelemetryRuleOverhead(w, r, generated.PostApiV1TelemetryRuleOverheadParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/events/attack", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsAttack(w, r, generated.PostApiV1EventsAttackParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/events/hook", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsHook(w, r, generated.PostApiV1EventsHookParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/events/performance", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsPerformance(w, r, generated.PostApiV1EventsPerformanceParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/events/crash", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsCrash(w, r, generated.PostApiV1EventsCrashParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/events/error", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1EventsError(w, r, generated.PostApiV1EventsErrorParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/dependencies", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1Dependencies(w, r, generated.PostApiV1DependenciesParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
			ingest.Post("/baseline-findings", func(w http.ResponseWriter, r *http.Request) {
				strict.PostApiV1BaselineFindings(w, r, generated.PostApiV1BaselineFindingsParams{
					XOhMyRaspAppID:     r.Header.Get("X-OhMyRasp-App-ID"),
					XOhMyRaspAppSecret: r.Header.Get("X-OhMyRasp-App-Secret"),
				})
			})
		})
	})

	return router
}

func (s *Server) limitByClientIP(next http.Handler) http.Handler {
	return s.limitByKey(func(r *http.Request) string {
		return "ip:" + s.clientIP(r)
	})(next)
}

func (s *Server) limitAuthenticatedUser(next http.Handler) http.Handler {
	return s.limitByKey(func(r *http.Request) string {
		userID := userFromContext(r.Context()).ID
		if userID == "" {
			return ""
		}
		return "user:" + userID
	})(next)
}

func (s *Server) limitAuthenticatedAgent(next http.Handler) http.Handler {
	return s.limitByKey(func(r *http.Request) string {
		agentID := chi.URLParam(r, "agentID")
		if agentID == "" {
			return ""
		}
		return "agent:" + agentID
	})(next)
}

func (s *Server) limitAuthenticatedApp(next http.Handler) http.Handler {
	return s.limitByKey(func(r *http.Request) string {
		appID := r.Header.Get("X-OhMyRasp-App-ID")
		if appID == "" {
			return ""
		}
		return "app:" + appID
	})(next)
}

func (s *Server) limitByKey(keyFn func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.rateLimiter == nil || s.rateLimit <= 0 || !shouldRateLimit(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			key := keyFn(r)
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}
			decision, err := s.rateLimiter.Allow(r.Context(), key, s.rateLimit, s.rateLimitWindow)
			if err != nil {
				// The limiter backend is unavailable. Fail OPEN for ordinary traffic
				// to preserve availability, but fail CLOSED for the login endpoint so
				// a backend outage cannot be used to bypass brute-force protection.
				if isLoginRequest(r) {
					s.logger.Warn("rate limiter unavailable, refusing login", "error", err)
					writeErrorResponse(w, http.StatusServiceUnavailable, "rate_limiter_unavailable", "login temporarily unavailable")
					return
				}
				s.logger.Warn("rate limiter failed open", "error", err)
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("X-RateLimit-Limit", strconv.FormatInt(decision.Limit, 10))
			w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(decision.Remaining, 10))
			if !decision.Allowed {
				w.Header().Set("Retry-After", strconv.FormatInt(maxInt64(1, int64(decision.RetryAfter/time.Second)), 10))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":       "rate_limited",
					"message":     "too many requests",
					"retry_after": decision.RetryAfter.String(),
					"status":      strconv.Itoa(http.StatusTooManyRequests),
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// shouldRateLimit reports whether a path is subject to request rate limiting.
// Everything is throttled except the cheap liveness/readiness probes, so
// endpoints such as /metrics and /v1/version are covered.
func shouldRateLimit(path string) bool {
	switch path {
	case "/healthz", "/readyz":
		return false
	default:
		return true
	}
}

// handleMetrics renders the Prometheus exposition, optionally gated by a bearer
// token and served from a short-lived cache so repeated scrapes do not run the
// expensive store queries on every request.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	token := bearerToken(r)
	switch {
	case s.metricsToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.metricsToken)) == 1:
		// The configured scraper is organization-wide.
	case s.metricsToken != "":
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		s.writeError(w, control.ErrUnauthorized)
		return
	case token != "":
		user, err := s.store.UserForToken(ctx, token)
		if err != nil {
			s.writeError(w, err)
			return
		}
		ctx = tenancy.WithScope(ctx, entitlementScope(withUser(ctx, user)))
	default:
		restricted, err := s.store.HasRestrictedOperators(ctx)
		if err != nil {
			s.writeError(w, err)
			return
		}
		if restricted {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			s.writeError(w, control.ErrUnauthorized)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(s.metrics.renderCached(ctx, s.store, s.clock, s.metricsCacheTTL)))
}

type readinessChecker interface {
	CheckReadiness(ctx context.Context) error
}

// handleReadyz reports readiness by pinging required dependencies. /healthz stays
// a cheap liveness probe; readiness returns 503 when a dependency is unreachable.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if checker, ok := s.store.(readinessChecker); ok {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := checker.CheckReadiness(ctx); err != nil {
			s.logger.Warn("readiness check failed", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")
	if token == auth {
		return ""
	}
	return strings.TrimSpace(token)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		wrapped := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(wrapped, r)
		s.logger.Info(
			"http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", wrapped.Status(),
			"bytes", wrapped.BytesWritten(),
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) requireAuthenticatedUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token := strings.TrimPrefix(auth, "Bearer ")
		if token == auth || token == "" {
			s.writeError(w, control.ErrUnauthorized)
			return
		}
		user, err := s.store.UserForToken(r.Context(), token)
		if err != nil {
			s.writeError(w, err)
			return
		}
		ctx := withSessionToken(withUser(r.Context(), user), token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requirePermission(permission permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !userHasPermission(userFromContext(r.Context()), permission) {
				s.writeError(w, control.ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func hasAnyRole(user control.User, roles []control.Role) bool {
	for _, have := range user.Roles {
		for _, want := range roles {
			if have == want {
				return true
			}
		}
	}
	return false
}

func (s *Server) requireAuthenticatedAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentID := chi.URLParam(r, "agentID")
		appID := r.Header.Get("X-OhMyRasp-App-ID")
		appSecret := r.Header.Get("X-OhMyRasp-App-Secret")
		if appID == "" || appSecret == "" || agentID == "" {
			s.writeError(w, control.ErrUnauthorized)
			return
		}
		if err := s.store.AuthorizeAgent(r.Context(), appID, appSecret, "", agentID); err != nil {
			s.writeError(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(withAuthenticatedAgent(r.Context(), appID, agentID)))
	})
}

func (s *Server) requireAuthenticatedApp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appID := r.Header.Get("X-OhMyRasp-App-ID")
		appSecret := r.Header.Get("X-OhMyRasp-App-Secret")
		if appID == "" || appSecret == "" {
			s.writeError(w, control.ErrUnauthorized)
			return
		}
		if err := s.store.AuthorizeAgent(r.Context(), appID, appSecret, "", ""); err != nil {
			s.writeError(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range s.trustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	peerHost := extractHost(r.RemoteAddr)
	peerAddr, err := parseIP(peerHost)
	if err != nil {
		return peerHost
	}
	if len(s.trustedProxies) == 0 || !s.isTrustedProxy(peerAddr) {
		return peerAddr.String()
	}
	if forwardedValues := r.Header.Values("X-Forwarded-For"); len(forwardedValues) > 0 {
		joined := strings.Join(forwardedValues, ",")
		if strings.TrimSpace(joined) != "" {
			if ip, ok := s.extractForwardedForIP(joined); ok {
				return ip
			}
			return peerAddr.String()
		}
	}
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		if addr, err := parseIP(extractHost(realIP)); err == nil {
			return addr.String()
		}
	}
	return peerAddr.String()
}

func (s *Server) extractForwardedForIP(header string) (string, bool) {
	parts := strings.Split(header, ",")
	var leftmostValid netip.Addr
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if candidate == "" {
			continue
		}
		addr, err := parseIP(extractHost(candidate))
		if err != nil {
			return "", false
		}
		leftmostValid = addr
		if !s.isTrustedProxy(addr) {
			return addr.String(), true
		}
	}
	if leftmostValid.IsValid() {
		return leftmostValid.String(), true
	}
	return "", false
}

func extractHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if parsedHost, _, err := net.SplitHostPort(trimmed); err == nil {
		return parsedHost
	}
	return strings.Trim(trimmed, "[]")
}

func parseIP(host string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

func maxInt64(left int64, right int64) int64 {
	if left > right {
		return left
	}
	return right
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func maxBodyBytes(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > limit {
				writeErrorResponse(w, http.StatusBadRequest, "batch_too_large", "request body exceeds maximum size")
				return
			}
			limited := http.MaxBytesReader(w, r.Body, limit)
			raw, err := io.ReadAll(limited)
			if err != nil {
				var maxBytesErr *http.MaxBytesError
				if errors.As(err, &maxBytesErr) {
					writeErrorResponse(w, http.StatusBadRequest, "batch_too_large", "request body exceeds maximum size")
					return
				}
				writeErrorResponse(w, http.StatusBadRequest, "invalid_json", err.Error())
				return
			}
			if len(bytes.TrimSpace(raw)) > 0 {
				dec := json.NewDecoder(bytes.NewReader(raw))
				var first json.RawMessage
				if err := dec.Decode(&first); err != nil {
					writeErrorResponse(w, http.StatusBadRequest, "invalid_json", err.Error())
					return
				}
				var trailing any
				if err := dec.Decode(&trailing); err != io.EOF {
					writeErrorResponse(w, http.StatusBadRequest, "invalid_json", "unexpected trailing data after JSON body")
					return
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, control.ErrUnauthorized):
		writeErrorResponse(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, control.ErrForbidden):
		writeErrorResponse(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, control.ErrAgentNotFound):
		writeErrorResponse(w, http.StatusNotFound, "agent_not_found", "agent not found")
	case errors.Is(err, control.ErrNotFound):
		writeErrorResponse(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, control.ErrInvalid):
		writeErrorResponse(w, http.StatusBadRequest, "invalid_request", err.Error())
	default:
		// Unmatched errors are treated as internal failures. The real error is
		// logged server-side (structured) but never leaked to the client, which
		// only receives a generic message to avoid disclosing internals.
		if s != nil && s.logger != nil {
			s.logger.Error("internal server error", "error", err.Error())
		}
		writeErrorResponse(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func writeErrorResponse(w http.ResponseWriter, status int, code string, message string) {
	writeJSON(w, status, map[string]any{"error": code, "message": message, "status": strconv.Itoa(status)})
}
