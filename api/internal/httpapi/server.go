package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/ohmyrasp/control-plane/internal/alerting"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
	"github.com/ohmyrasp/control-plane/internal/plan"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

type Server struct {
	store  control.Store
	logger *slog.Logger
	// console holds the built web console, or is nil (WithConsole).
	console         fs.FS
	rateLimiter     RateLimiter
	rateLimit       int64
	rateLimitWindow time.Duration
	trustedProxies  []netip.Prefix
	metrics         *metricsRecorder
	now             func() time.Time
	metricsToken    string
	metricsCacheTTL time.Duration
	loginThrottle   *loginThrottle
	bodies          *bodyAdmission
	// webhook sends alert target tests the way the delivery worker sends.
	webhook *alerting.Webhook
}

type RateLimiter interface {
	// Allow counts a request under key and says whether limit let it in.
	Allow(ctx context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error)
	// Room says whether limit would let one more in, and counts nothing.
	Room(ctx context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error)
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
		bodies:          newBodyAdmission(),
		webhook:         alerting.DefaultWebhook(),
	}
}

func (s *Server) WithRateLimiter(limiter RateLimiter, limit int64, window time.Duration) *Server {
	s.rateLimiter = limiter
	s.rateLimit = limit
	s.rateLimitWindow = window
	return s
}

// WithAlertWebhook makes alert target tests send through the delivery
// worker's own webhook, so a test reaches exactly what a delivery would.
func (s *Server) WithAlertWebhook(webhook *alerting.Webhook) *Server {
	s.webhook = webhook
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

const (
	appIDHeader     = "X-OhMyRasp-App-ID"
	appSecretHeader = "X-OhMyRasp-App-Secret"
)

// Routes serves the contract: the router generated from api/openapi.yaml binds
// every operation to the strict handler, and serve serves each of its routes
// behind the edge checks of its operation.
func (s *Server) Routes() http.Handler {
	operationRoutes := chi.NewRouter()
	generated.HandlerWithOptions(s.openAPIStrictHandler(), generated.ChiServerOptions{
		BaseRouter:       operationRoutes,
		ErrorHandlerFunc: s.writeParameterError,
	})
	return s.serve(operationRoutes)
}

// closeUntilRead serves a request that declares a body on a connection
// that closes after the answer, and reads no more of it, unless the body
// has been read to its end. The server otherwise reads an unread body of
// up to 256 KiB to reuse the connection, before the answer when the
// connection is kept and after it when it closes, so a request refused
// without reading its body (unauthenticated, undeclared, over its limits,
// no room, not JSON) would keep its connection and a goroutine until the
// client had sent what was refused. A read deadline already past makes
// that read fail at once; a connection that takes no deadline is closed as
// the server closes it.
func closeUntilRead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength == 0 {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Connection", "close")
		body := &readToEnd{ReadCloser: r.Body, header: w.Header()}
		r.Body = body
		defer func() {
			if !body.ended {
				_ = http.NewResponseController(w).SetReadDeadline(time.Now())
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// readToEnd keeps the connection of a request once its body has been read
// to its end (closeUntilRead).
type readToEnd struct {
	io.ReadCloser
	header http.Header
	ended  bool
}

func (b *readToEnd) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.ended = true
		b.header.Del("Connection")
	}
	return n, err
}

// serve returns the handler that serves the routes of source, each behind
// the edge of its operation, on a router it builds privately and returns as
// a plain http.Handler, so nothing can add a route, a middleware or a
// fallback to it once it serves. Only routes are taken from source, found by
// walking it, mounts included: its middleware and fallbacks are not, a route
// behind middleware of its own would run it before the edge and panics, and
// so does a set of routes other than the spec's operations. A request no
// route serves is answered by the router's own fallbacks: with the console
// where the server has one, or in the contract's error shape.
func (s *Server) serve(source chi.Routes) http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.RequestID, s.logRequests, middleware.Recoverer, closeUntilRead)
	router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if s.servesConsole(r) {
			s.serveConsole(w, r)
			return
		}
		writeErrorResponse(w, http.StatusNotFound, "not_found", "No operation is served at this path.", nil)
	})
	router.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		writeErrorResponse(w, http.StatusMethodNotAllowed, "method_not_allowed", "No operation is served with this method at this path.", nil)
	})
	served := map[string]string{}
	err := chi.Walk(source, func(method string, pattern string, endpoint http.Handler, middlewares ...func(http.Handler) http.Handler) error {
		if len(middlewares) > 0 {
			return fmt.Errorf("edge: %s %s: %d middleware wrap the generated endpoint", method, pattern, len(middlewares))
		}
		operation, checked := s.edge(method, pattern, endpoint)
		router.Method(method, pattern, checked)
		served[method+" "+pattern] = operation
		return nil
	})
	if err != nil {
		panic(err.Error())
	}
	declared := map[string]string{}
	for pattern, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			declared[method+" "+pattern] = strictName(op.OperationID)
		}
	}
	if !maps.Equal(served, declared) {
		var missing []string
		for route := range declared {
			if _, ok := served[route]; !ok {
				missing = append(missing, route)
			}
		}
		slices.Sort(missing)
		panic(fmt.Sprintf("edge: the routes do not serve %s", strings.Join(missing, ", ")))
	}
	return http.HandlerFunc(router.ServeHTTP)
}

// edge serves endpoint, the generated endpoint of the route at method and
// pattern, behind its operation's checks, and names the operation, which it
// takes from the endpoint and serves by the operation's plan. An endpoint
// it cannot name, or one that serves an operation the contract declares at
// another route, panics, so the server never starts with a route whose
// checks are unknown. Every request is canonical before any check reads it
// (canonicalPath, canonicalInputs). Probes pass unchecked; everything else
// is rate limited, by the caller once its credentials name one and by its
// address until then; every operation that serves an agent or a signed-in
// person authenticates that kind of caller before anything else reads the
// request, so a caller without its credentials learns nothing about which
// inputs, or which agents, would have been accepted.
func (s *Server) edge(method string, pattern string, endpoint http.Handler) (string, http.Handler) {
	fail := func(format string, args ...any) {
		panic(fmt.Sprintf("edge: %s %s: ", method, pattern) + fmt.Sprintf(format, args...))
	}
	name, err := operationName(endpoint)
	if err != nil {
		fail("%v", err)
	}
	read, declared := plans[name]
	if !declared || read.Method != method || read.Pattern != pattern {
		fail("the endpoint serves %s, which the contract does not declare at this route", name)
	}
	inputs := s.canonicalInputs(read)
	var checked http.Handler
	switch {
	case name == "GetHealth" || name == "GetReadiness":
		checked = inputs(endpoint)
	case name == "GetMetrics":
		checked = s.limitByClientIP(s.authorizeMetrics(inputs(endpoint)))
	case name == "Login":
		checked = s.limitByClientIP(inputs(s.throttleLogin(endpoint.ServeHTTP)))
	case read.Capability == plan.Public:
		checked = s.limitByClientIP(inputs(endpoint))
	case read.Capability == plan.Agent:
		checked = s.limitGuesses(s.authenticateAgent(s.limitAuthenticatedAgent(inputs(endpoint))))
	default:
		if _, ruled := operations[name]; !ruled {
			fail("operation %s serves signed-in people and has no tenancy rule", name)
		}
		checked = s.limitGuesses(s.authenticateUser(s.limitAuthenticatedUser(inputs(endpoint))))
	}
	return name, canonicalPath(checked)
}

// wrapperMethodPrefix starts the function name of every generated endpoint,
// a method value of generated.ServerInterfaceWrapper.
var wrapperMethodPrefix = reflect.TypeFor[generated.ServerInterfaceWrapper]().PkgPath() + ".(*ServerInterfaceWrapper)."

// operationName names the operation a generated endpoint serves: the method
// of generated.ServerInterfaceWrapper it calls is named after the operation.
// The name comes from how the pinned toolchain spells a method value's
// function ("pkg.(*T).Method-fm"). A toolchain that spells it otherwise makes
// every route unnameable, which panics when the router is built: CI fails and
// the server does not start, so a naming break never serves an open route.
func operationName(endpoint http.Handler) (string, error) {
	handler, ok := endpoint.(http.HandlerFunc)
	if !ok {
		return "", fmt.Errorf("the endpoint is a %T, not a method of generated.ServerInterfaceWrapper", endpoint)
	}
	function := runtime.FuncForPC(reflect.ValueOf(handler).Pointer())
	if function == nil {
		return "", errors.New("the endpoint has no function name")
	}
	method, ok := strings.CutPrefix(function.Name(), wrapperMethodPrefix)
	if !ok {
		return "", fmt.Errorf("the endpoint %s is not a method of generated.ServerInterfaceWrapper", function.Name())
	}
	return strings.TrimSuffix(method, "-fm"), nil
}

// limitByClientIP counts every request of an operation that needs no
// credentials against the address it came from.
func (s *Server) limitByClientIP(next http.Handler) http.Handler {
	return s.limitByKey(s.addressKey)(next)
}

func (s *Server) addressKey(r *http.Request) string { return "ip:" + s.clientIP(r) }

// limitGuesses refuses, before any store reads their credentials, the
// requests of an address that has used up its limit on requests that named no
// caller (refuseCaller counts them). A caller that is identified has a limit
// of its own and costs its address nothing, because an address is not a
// caller: a company behind one proxy, or a fleet behind one gateway, is many.
func (s *Server) limitGuesses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.rateLimiter == nil || s.admit(w, r, s.addressKey(r), s.rateLimiter.Room) {
			next.ServeHTTP(w, r)
		}
	})
}

// refuseCaller answers a request whose credentials did not name its caller,
// and counts it against its address (limitGuesses) unless it is the store that
// failed.
func (s *Server) refuseCaller(w http.ResponseWriter, r *http.Request, err error) {
	guess := errors.Is(err, control.ErrUnauthorized) || errors.Is(err, control.ErrNotFound)
	if guess && s.rateLimiter != nil && s.rateLimit > 0 {
		if _, countErr := s.rateLimiter.Allow(r.Context(), s.addressKey(r), s.rateLimit, s.rateLimitWindow); countErr != nil {
			s.logger.Warn("rate limiter failed to count a refused caller", "error", countErr)
		}
	}
	s.writeError(w, err)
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

// limitAuthenticatedAgent gives each agent its own bucket on the routes that
// name it, and each application one on the others.
func (s *Server) limitAuthenticatedAgent(next http.Handler) http.Handler {
	return s.limitByKey(func(r *http.Request) string {
		if agentID := chi.URLParam(r, "agentID"); agentID != "" {
			return "agent:" + agentID
		}
		return "app:" + r.Header.Get(appIDHeader)
	})(next)
}

func (s *Server) limitByKey(keyFn func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFn(r)
			if s.rateLimiter == nil || key == "" || s.admit(w, r, key, s.rateLimiter.Allow) {
				next.ServeHTTP(w, r)
			}
		})
	}
}

// admit asks the limiter whether the request may go on under key, and answers
// it when it may not.
func (s *Server) admit(w http.ResponseWriter, r *http.Request, key string, ask func(context.Context, string, int64, time.Duration) (control.RateLimitDecision, error)) bool {
	if s.rateLimit <= 0 {
		return true
	}
	decision, err := ask(r.Context(), key, s.rateLimit, s.rateLimitWindow)
	if err != nil {
		// The limiter backend is unavailable. Fail OPEN for ordinary traffic
		// to preserve availability, but fail CLOSED for the login endpoint so
		// a backend outage cannot be used to bypass brute-force protection.
		if isLoginRequest(r) {
			s.logger.Warn("rate limiter unavailable, refusing login", "error", err)
			writeErrorResponse(w, http.StatusServiceUnavailable, "rate_limiter_unavailable", "Sign-in is temporarily unavailable. Try again later.", nil)
			return false
		}
		s.logger.Warn("rate limiter failed open", "error", err)
		return true
	}
	w.Header().Set("X-RateLimit-Limit", strconv.FormatInt(decision.Limit, 10))
	w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(decision.Remaining, 10))
	if !decision.Allowed {
		w.Header().Set("Retry-After", strconv.FormatInt(maxInt64(1, int64(decision.RetryAfter/time.Second)), 10))
		writeErrorResponse(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Try again later.", nil)
		return false
	}
	return true
}

// authorizeMetrics gates /metrics. With a configured token only that token
// scrapes, installation-wide. Without one, a session token scrapes the
// caller's applications, and an anonymous scrape is allowed, installation-wide,
// only while no operator is restricted to some applications and only to who
// reaches the server directly: a proxy brings the console's visitors.
func (s *Server) authorizeMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		token := bearerToken(r)
		switch {
		case s.metricsToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.metricsToken)) == 1:
			ctx = tenancy.WithScope(ctx, tenancy.All())
		case s.metricsToken != "":
			s.refuseMetrics(w)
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
			if restricted || r.Header.Get("X-Forwarded-For") != "" {
				s.refuseMetrics(w)
				return
			}
			ctx = tenancy.WithScope(ctx, tenancy.All())
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) refuseMetrics(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
	s.writeError(w, control.ErrUnauthorized)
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

// authenticateUser resolves the session token to its user. Agent credentials
// authenticate agent operations only: a request carrying either header, with
// any values or none, is refused before anything is looked up, whatever else
// it carries.
func (s *Server) authenticateUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasAppID := r.Header[http.CanonicalHeaderKey(appIDHeader)]
		_, hasAppSecret := r.Header[http.CanonicalHeaderKey(appSecretHeader)]
		token := bearerToken(r)
		if token == "" || hasAppID || hasAppSecret {
			s.refuseCaller(w, r, control.ErrUnauthorized)
			return
		}
		user, err := s.store.UserForToken(r.Context(), token)
		if err != nil {
			s.refuseCaller(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(withSessionToken(withUser(r.Context(), user), token)))
	})
}

// authenticateAgent checks the application credentials and, on routes that
// name an agent, that the agent belongs to the application, and puts the
// credential it matched in the context: every write of the request confirms
// it again. Ids no store can hold never reach the store: such an application
// id is unknown, and such an agent id names no agent of an application that
// authenticates.
func (s *Server) authenticateAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appID, appSecret := r.Header.Get(appIDHeader), r.Header.Get(appSecretHeader)
		agentID := chi.URLParam(r, "agentID")
		if appID == "" || appSecret == "" || !control.StorableText(appID) {
			s.refuseCaller(w, r, control.ErrUnauthorized)
			return
		}
		if !control.StorableText(agentID) {
			if _, err := s.store.AuthorizeAgent(r.Context(), appID, appSecret, "", ""); err != nil {
				s.refuseCaller(w, r, err)
				return
			}
			s.refuseCaller(w, r, control.ErrAgentNotFound)
			return
		}
		credential, err := s.store.AuthorizeAgent(r.Context(), appID, appSecret, "", agentID)
		if err != nil {
			s.refuseCaller(w, r, err)
			return
		}
		ctx := control.WithAgentCredential(withAgentClient(r.Context()), credential)
		if agentID != "" {
			ctx = withAuthenticatedAgent(ctx, appID, agentID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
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
