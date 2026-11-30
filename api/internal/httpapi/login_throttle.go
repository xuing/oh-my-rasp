package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5/middleware"
)

const (
	loginPath = "/api/v1/auth/login"

	defaultLoginMaxFailures = 5
	defaultLoginLockout     = 15 * time.Minute
	defaultLoginMaxEntries  = 10000

	maxLoginBodyPeek = 1 << 20 // 1 MiB
)

// LoginThrottleStore backs failed-login lockout tracking in a shared store
// (such as Valkey) so multiple API replicas enforce the same account lockouts.
type LoginThrottleStore interface {
	CheckLoginLockout(ctx context.Context, key string) (retryAfter time.Duration, allowed bool, err error)
	RecordLoginFailure(ctx context.Context, key string, maxFailures int, lockout time.Duration) (locked bool, err error)
	ResetLoginFailures(ctx context.Context, key string) error
}

// loginThrottle applies a per-key (IP + account) failed-login backoff. When a
// LoginThrottleStore (Valkey) is configured it uses that shared store; when
// absent (or temporarily unreachable) it falls back to a bounded in-memory map.
type loginThrottle struct {
	mu          sync.Mutex
	entries     map[string]*loginThrottleEntry
	maxFailures int
	lockout     time.Duration
	maxEntries  int
	store       LoginThrottleStore
}

type loginThrottleEntry struct {
	failures    int
	updatedAt   time.Time
	lockedUntil time.Time
}

func newLoginThrottle(maxFailures int, lockout time.Duration) *loginThrottle {
	return newLoginThrottleWithLimit(maxFailures, lockout, defaultLoginMaxEntries)
}

func newLoginThrottleWithLimit(maxFailures int, lockout time.Duration, maxEntries int) *loginThrottle {
	if maxFailures <= 0 {
		maxFailures = defaultLoginMaxFailures
	}
	if lockout <= 0 {
		lockout = defaultLoginLockout
	}
	if maxEntries <= 0 {
		maxEntries = defaultLoginMaxEntries
	}
	return &loginThrottle{
		entries:     make(map[string]*loginThrottleEntry),
		maxFailures: maxFailures,
		lockout:     lockout,
		maxEntries:  maxEntries,
	}
}

func (t *loginThrottle) check(ctx context.Context, key string, now time.Time) (time.Duration, bool) {
	localRetry, localAllowed := t.retryAfter(key, now)
	if t.store == nil {
		return localRetry, localAllowed
	}
	storeRetry, storeAllowed, err := t.store.CheckLoginLockout(ctx, key)
	if err != nil {
		return localRetry, localAllowed
	}
	if !storeAllowed && !localAllowed {
		if storeRetry >= localRetry {
			return storeRetry, false
		}
		return localRetry, false
	}
	if !storeAllowed {
		return storeRetry, false
	}
	if !localAllowed {
		return localRetry, false
	}
	return 0, true
}

func (t *loginThrottle) fail(ctx context.Context, key string, now time.Time) {
	if t.store != nil {
		if _, err := t.store.RecordLoginFailure(ctx, key, t.maxFailures, t.lockout); err == nil {
			return
		}
	}
	t.recordFailure(key, now)
}

func (t *loginThrottle) succeed(ctx context.Context, key string) {
	if t.store != nil {
		_ = t.store.ResetLoginFailures(ctx, key)
	}
	t.recordSuccess(key)
}

// retryAfter reports whether a login attempt for key is currently permitted. If
// the key is locked out it returns the remaining backoff duration and false.
func (t *loginThrottle) retryAfter(key string, now time.Time) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.entries[key]
	if entry == nil {
		return 0, true
	}
	if entry.lockedUntil.After(now) {
		return entry.lockedUntil.Sub(now), false
	}
	// The lock expired or the tracking window went stale; forget the key so
	// counting restarts and the map does not grow without bound.
	if !entry.lockedUntil.IsZero() || now.Sub(entry.updatedAt) > t.lockout {
		delete(t.entries, key)
	}
	return 0, true
}

func (t *loginThrottle) recordFailure(key string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.entries[key]
	if entry == nil {
		if len(t.entries) >= t.maxEntries {
			t.evictLocked(now)
		}
		entry = &loginThrottleEntry{}
		t.entries[key] = entry
	} else if !entry.lockedUntil.IsZero() && !entry.lockedUntil.After(now) {
		entry = &loginThrottleEntry{}
		t.entries[key] = entry
	} else if entry.lockedUntil.IsZero() && now.Sub(entry.updatedAt) > t.lockout {
		entry = &loginThrottleEntry{}
		t.entries[key] = entry
	}
	entry.updatedAt = now
	entry.failures++
	if entry.failures >= t.maxFailures {
		entry.lockedUntil = now.Add(t.lockout)
		entry.failures = 0
	}
}

func (t *loginThrottle) evictLocked(now time.Time) {
	for key, entry := range t.entries {
		if (!entry.lockedUntil.IsZero() && !entry.lockedUntil.After(now)) ||
			(entry.lockedUntil.IsZero() && now.Sub(entry.updatedAt) > t.lockout) {
			delete(t.entries, key)
		}
	}
	if len(t.entries) < t.maxEntries {
		return
	}
	// Prefer evicting the oldest unlocked entry so a flood of single-failure
	// attempts cannot displace actively locked-out attackers.
	var oldestUnlockedKey string
	var oldestUnlockedAt time.Time
	var oldestAnyKey string
	var oldestAnyAt time.Time
	for key, entry := range t.entries {
		if oldestAnyKey == "" || entry.updatedAt.Before(oldestAnyAt) {
			oldestAnyKey = key
			oldestAnyAt = entry.updatedAt
		}
		if !entry.lockedUntil.After(now) {
			if oldestUnlockedKey == "" || entry.updatedAt.Before(oldestUnlockedAt) {
				oldestUnlockedKey = key
				oldestUnlockedAt = entry.updatedAt
			}
		}
	}
	if oldestUnlockedKey != "" {
		delete(t.entries, oldestUnlockedKey)
		return
	}
	if oldestAnyKey != "" {
		delete(t.entries, oldestAnyKey)
	}
}

func (t *loginThrottle) recordSuccess(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}

// throttleLogin wraps the login handler with the per-account backoff. Failed
// (401) attempts increment the counter, successful ones reset it.
func (s *Server) throttleLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.loginThrottle == nil {
			next(w, r)
			return
		}
		key := loginThrottleKey(s.clientIP(r), peekLoginEmail(r))
		if retry, ok := s.loginThrottle.check(r.Context(), key, s.clock()); !ok {
			s.writeLoginLocked(w, retry)
			return
		}
		wrapped := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next(wrapped, r)
		switch status := wrapped.Status(); {
		case status == http.StatusUnauthorized:
			s.loginThrottle.fail(r.Context(), key, s.clock())
		case status >= 200 && status < 300:
			s.loginThrottle.succeed(r.Context(), key)
		}
	}
}

func (s *Server) writeLoginLocked(w http.ResponseWriter, retryAfter time.Duration) {
	seconds := int64(retryAfter / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"error":       "login_locked",
		"message":     "too many failed login attempts, try again later",
		"retry_after": retryAfter.String(),
		"status":      strconv.Itoa(http.StatusTooManyRequests),
	})
}

func loginThrottleKey(ip string, email string) string {
	if email == "" {
		return "ip:" + ip
	}
	return "ip:" + ip + "|acct:" + email
}

// peekLoginEmail extracts the login account from the request body without
// consuming it: the body is restored so the downstream handler can decode it.
func peekLoginEmail(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxLoginBodyPeek))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	var payload struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(body, &payload)
	return normalizeLoginEmail(payload.Email)
}

func normalizeLoginEmail(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if addr, err := mail.ParseAddress(trimmed); err == nil && addr != nil && strings.TrimSpace(addr.Address) != "" {
		return strings.ToLower(strings.TrimSpace(addr.Address))
	}
	return strings.ToLower(trimmed)
}

func isLoginRequest(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == loginPath
}
