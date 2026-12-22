package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

func TestRateLimiterRejectsAPIRequests(t *testing.T) {
	server := NewServer(testStore(t, time.Now), slog.Default()).
		WithRateLimiter(staticLimiter{allowed: false}, 1, time.Minute)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"admin@ohmyrasp.local","password":"change-me"}`))
	request.Header.Set("Content-Type", "application/json")

	server.Routes().ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header")
	}
}

func TestRateLimiterSkipsHealthEndpoints(t *testing.T) {
	server := NewServer(testStore(t, time.Now), slog.Default()).
		WithRateLimiter(staticLimiter{allowed: false}, 1, time.Minute)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)

	server.Routes().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected health endpoint to skip rate limit, got %d", response.Code)
	}
}

func TestUntrustedProxyCannotSpoofForwardedIP(t *testing.T) {
	limiter := newRecordingLimiter(1)
	// Default server has no trusted proxies configured.
	handler := NewServer(testStore(t, time.Now), discardLogger()).
		WithRateLimiter(limiter, 1, time.Minute).
		Routes()

	first := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/v1/version", nil)
	req1.RemoteAddr = "198.51.100.7:41000"
	req1.Header.Set("X-Forwarded-For", "203.0.113.1")
	req1.Header.Set("X-Real-IP", "203.0.113.2")
	handler.ServeHTTP(first, req1)
	if first.Code != http.StatusOK {
		t.Fatalf("first request: expected 200, got %d", first.Code)
	}

	// Attacker rotates XFF/X-Real-IP from the same RemoteAddr; must hit the same bucket.
	second := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/v1/version", nil)
	req2.RemoteAddr = "198.51.100.7:41001"
	req2.Header.Set("X-Forwarded-For", "203.0.113.99")
	req2.Header.Set("X-Real-IP", "203.0.113.100")
	handler.ServeHTTP(second, req2)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second request with spoofed XFF: expected 429, got %d", second.Code)
	}
	for _, key := range limiter.seenKeys() {
		if key != "ip:198.51.100.7" {
			t.Fatalf("expected direct peer IP bucket ip:198.51.100.7, got %q", key)
		}
	}
}

func TestTrustedProxyHonorsForwardedHeadersRightToLeft(t *testing.T) {
	prefixes, err := ParseTrustedProxies("10.0.0.0/8, 127.0.0.1")
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}
	limiter := newRecordingLimiter(10)
	server := NewServer(testStore(t, time.Now), discardLogger()).
		WithTrustedProxies(prefixes).
		WithRateLimiter(limiter, 10, time.Minute)
	handler := server.Routes()

	// Trusted proxy with attacker-prepended XFF entry + real client + trusted hop.
	req1 := httptest.NewRequest(http.MethodGet, "/v1/version", nil)
	req1.RemoteAddr = "10.0.0.2:50000"
	req1.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.42, 10.0.0.9")
	handler.ServeHTTP(httptest.NewRecorder(), req1)

	// Trusted proxy sending multiple X-Forwarded-For header lines in wire order.
	reqMulti := httptest.NewRequest(http.MethodGet, "/v1/version", nil)
	reqMulti.RemoteAddr = "10.0.0.2:50003"
	reqMulti.Header.Add("X-Forwarded-For", "6.6.6.6")
	reqMulti.Header.Add("X-Forwarded-For", "203.0.113.77, 10.0.0.8")
	handler.ServeHTTP(httptest.NewRecorder(), reqMulti)

	// Trusted proxy with X-Real-IP only.
	req2 := httptest.NewRequest(http.MethodGet, "/v1/version", nil)
	req2.RemoteAddr = "127.0.0.1:50001"
	req2.Header.Set("X-Real-IP", "203.0.113.55")
	handler.ServeHTTP(httptest.NewRecorder(), req2)

	// Untrusted peer outside 10.0.0.0/8 attempting to spoof XFF.
	req3 := httptest.NewRequest(http.MethodGet, "/v1/version", nil)
	req3.RemoteAddr = "198.51.100.88:50002"
	req3.Header.Set("X-Forwarded-For", "203.0.113.1")
	handler.ServeHTTP(httptest.NewRecorder(), req3)

	got := limiter.seenKeys()
	want := []string{"ip:203.0.113.42", "ip:203.0.113.77", "ip:203.0.113.55", "ip:198.51.100.88"}
	if len(got) != len(want) {
		t.Fatalf("unexpected recorded keys: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("key[%d]: got %q want %q (all: %v)", i, got[i], want[i], got)
		}
	}

	if _, err := ParseTrustedProxies("not-a-cidr"); err == nil {
		t.Fatal("expected ParseTrustedProxies to reject invalid entry")
	}
}

func TestRateLimiterUsesDistinctBucketsPerAgentID(t *testing.T) {
	store := testStore(t, time.Now)
	admin := seededAdmin(t, store)
	app, err := store.CreateApplication(admin.In(context.Background()), control.Application{Name: "Rate Limit App"})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(context.Background()), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create env: %v", err)
	}
	agentA, err := storetest.RegisterAgent(context.Background(), store, app.ID, app.Secret, control.Agent{
		EnvironmentID: env.ID,
		Hostname:      "node-a",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register agent A: %v", err)
	}
	agentB, err := storetest.RegisterAgent(context.Background(), store, app.ID, app.Secret, control.Agent{
		EnvironmentID: env.ID,
		Hostname:      "node-b",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register agent B: %v", err)
	}

	limiter := newRecordingLimiter(1)
	handler := NewServer(store, discardLogger()).
		WithRateLimiter(limiter, 1, time.Minute).
		Routes()

	callHeartbeat := func(agentID string, remoteAddr string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/heartbeat", strings.NewReader(`{"status":"online"}`))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-OhMyRasp-App-ID", app.ID)
		req.Header.Set("X-OhMyRasp-App-Secret", app.Secret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	callPolicy := func(agentID string, remoteAddr string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+agentID+"/policy", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("X-OhMyRasp-App-ID", app.ID)
		req.Header.Set("X-OhMyRasp-App-Secret", app.Secret)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Every call comes from one address, as from a fleet behind one gateway.
	const gateway = "198.51.100.10:40001"
	if code := callHeartbeat(agentA.ID, gateway); code != http.StatusOK {
		t.Fatalf("agent A first heartbeat: expected 200, got %d", code)
	}
	if code := callHeartbeat(agentA.ID, gateway); code != http.StatusTooManyRequests {
		t.Fatalf("agent A second heartbeat: expected 429, got %d", code)
	}
	// Agent B shares the same app credentials, but must have its own bucket.
	if code := callPolicy(agentB.ID, gateway); code != http.StatusOK {
		t.Fatalf("agent B first policy pull: expected 200 despite agent A exhaustion, got %d", code)
	}
	if code := callPolicy(agentB.ID, gateway); code != http.StatusTooManyRequests {
		t.Fatalf("agent B second policy pull: expected 429, got %d", code)
	}

	keys := limiter.seenKeys()
	wantKeys := []string{
		"agent:" + agentA.ID,
		"agent:" + agentA.ID,
		"agent:" + agentB.ID,
		"agent:" + agentB.ID,
	}
	if len(keys) != len(wantKeys) {
		t.Fatalf("unexpected limiter keys: got %v want %v", keys, wantKeys)
	}
	for i := range wantKeys {
		if keys[i] != wantKeys[i] {
			t.Fatalf("limiter key[%d]: got %q want %q", i, keys[i], wantKeys[i])
		}
	}
}

func TestUnauthenticatedAgentRequestsCannotExhaustAgentQuota(t *testing.T) {
	store := testStore(t, time.Now)
	admin := seededAdmin(t, store)
	app, err := store.CreateApplication(admin.In(context.Background()), control.Application{Name: "Auth Scope App"})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}
	env, err := store.CreateEnvironment(admin.In(context.Background()), app.ID, control.Environment{Name: "prod", Kind: "production"})
	if err != nil {
		t.Fatalf("create env: %v", err)
	}
	agent, err := storetest.RegisterAgent(context.Background(), store, app.ID, app.Secret, control.Agent{
		EnvironmentID: env.ID,
		Hostname:      "node-victim",
		Runtime:       "java",
		Version:       "1.0.0",
	})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}

	limiter := newRecordingLimiter(1)
	handler := NewServer(store, discardLogger()).
		WithRateLimiter(limiter, 1, time.Minute).
		Routes()

	// Attacker hammers agent's heartbeat with invalid/missing secret from different IPs.
	for i, remote := range []string{"203.0.113.10:1234", "203.0.113.11:1234", "203.0.113.12:1234"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agent.ID+"/heartbeat", strings.NewReader(`{"status":"online"}`))
		req.RemoteAddr = remote
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-OhMyRasp-App-ID", app.ID)
		req.Header.Set("X-OhMyRasp-App-Secret", "wrong-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated probe %d: expected 401, got %d", i, rec.Code)
		}
	}

	// None of the unauthenticated attempts may have charged agent:<id>.
	for _, key := range limiter.seenKeys() {
		if key == "agent:"+agent.ID {
			t.Fatalf("unauthenticated request charged agent bucket %q (keys=%v)", key, limiter.seenKeys())
		}
	}

	// Legitimate agent heartbeat must still succeed with its full quota intact.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agent.ID+"/heartbeat", strings.NewReader(`{"status":"online"}`))
	req.RemoteAddr = "198.51.100.50:4321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OhMyRasp-App-ID", app.ID)
	req.Header.Set("X-OhMyRasp-App-Secret", app.Secret)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("legitimate agent heartbeat: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

// An address that keeps presenting credentials that name nobody is refused
// before they are read, whatever it presents next, and other addresses are not.
func TestRefusedCredentialsUseUpTheirAddress(t *testing.T) {
	store := testStore(t, time.Now)
	limiter := newRecordingLimiter(2)
	handler := NewServer(store, discardLogger()).
		WithRateLimiter(limiter, 2, time.Minute).
		Routes()
	call := func(path string, remoteAddr string, headers map[string]string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = remoteAddr
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	session := map[string]string{"Authorization": "Bearer guess"}
	secret := map[string]string{"X-OhMyRasp-App-ID": "app_guess", "X-OhMyRasp-App-Secret": "guess"}
	if code := call("/api/v1/me", "203.0.113.10:1", session); code != http.StatusUnauthorized {
		t.Fatalf("guessed session: expected 401, got %d", code)
	}
	if code := call("/api/v1/agents/agt_1/policy", "203.0.113.10:2", secret); code != http.StatusUnauthorized {
		t.Fatalf("guessed secret: expected 401, got %d", code)
	}
	if code := call("/api/v1/me", "203.0.113.10:3", session); code != http.StatusTooManyRequests {
		t.Fatalf("a third guess from the address: expected 429, got %d", code)
	}
	if code := call("/api/v1/me", "203.0.113.11:1", session); code != http.StatusUnauthorized {
		t.Fatalf("a guess from another address: expected 401, got %d", code)
	}
}

type staticLimiter struct {
	allowed bool
}

func (s staticLimiter) Allow(_ context.Context, _ string, limit int64, window time.Duration) (control.RateLimitDecision, error) {
	return control.RateLimitDecision{
		Allowed:    s.allowed,
		Limit:      limit,
		Remaining:  0,
		RetryAfter: window,
	}, nil
}

func (s staticLimiter) Room(ctx context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error) {
	return s.Allow(ctx, key, limit, window)
}

type recordingLimiter struct {
	mu     sync.Mutex
	limit  int64
	counts map[string]int64
	keys   []string
}

func newRecordingLimiter(limit int64) *recordingLimiter {
	return &recordingLimiter{
		limit:  limit,
		counts: make(map[string]int64),
	}
}

func (l *recordingLimiter) Allow(_ context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys = append(l.keys, key)
	l.counts[key]++
	return l.decide(l.counts[key], limit, window), nil
}

func (l *recordingLimiter) Room(_ context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.decide(l.counts[key]+1, limit, window), nil
}

func (l *recordingLimiter) decide(count int64, limit int64, window time.Duration) control.RateLimitDecision {
	effectiveLimit := limit
	if l.limit > 0 {
		effectiveLimit = l.limit
	}
	remaining := effectiveLimit - count
	if remaining < 0 {
		remaining = 0
	}
	return control.RateLimitDecision{
		Allowed:    count <= effectiveLimit,
		Limit:      effectiveLimit,
		Remaining:  remaining,
		RetryAfter: window,
	}
}

func (l *recordingLimiter) seenKeys() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.keys...)
}
