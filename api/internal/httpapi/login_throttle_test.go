package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoginThrottleLocksAfterMaxFailures(t *testing.T) {
	base := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	throttle := newLoginThrottle(3, 15*time.Minute)
	key := loginThrottleKey("203.0.113.7", "admin@ohmyrasp.local")

	for i := 0; i < 2; i++ {
		if _, ok := throttle.retryAfter(key, base); !ok {
			t.Fatalf("attempt %d should be permitted before the limit", i)
		}
		throttle.recordFailure(key, base)
	}
	// Third failure trips the lockout.
	if _, ok := throttle.retryAfter(key, base); !ok {
		t.Fatal("third attempt should still be permitted")
	}
	throttle.recordFailure(key, base)

	retry, ok := throttle.retryAfter(key, base)
	if ok {
		t.Fatal("expected the account to be locked out after reaching max failures")
	}
	if retry <= 0 || retry > 15*time.Minute {
		t.Fatalf("unexpected retry-after duration: %s", retry)
	}

	// Still locked before the window elapses.
	if _, ok := throttle.retryAfter(key, base.Add(14*time.Minute)); ok {
		t.Fatal("expected the account to remain locked within the window")
	}
	// Unlocked once the window passes.
	if _, ok := throttle.retryAfter(key, base.Add(16*time.Minute)); !ok {
		t.Fatal("expected the account to unlock after the window elapses")
	}
}

func TestLoginThrottleSuccessResets(t *testing.T) {
	now := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	throttle := newLoginThrottle(3, time.Minute)
	key := loginThrottleKey("203.0.113.7", "admin@ohmyrasp.local")

	throttle.recordFailure(key, now)
	throttle.recordFailure(key, now)
	throttle.recordSuccess(key)

	// After a success, the failure count is cleared and a fresh set of failures
	// is required to trip the lock again.
	throttle.recordFailure(key, now)
	throttle.recordFailure(key, now)
	if _, ok := throttle.retryAfter(key, now); !ok {
		t.Fatal("expected success to reset the failure counter")
	}
}

func TestLoginThrottleKeysAreScopedPerAccountAndIP(t *testing.T) {
	if loginThrottleKey("10.0.0.1", "a@x") == loginThrottleKey("10.0.0.2", "a@x") {
		t.Fatal("expected different IPs to produce different keys")
	}
	if loginThrottleKey("10.0.0.1", "a@x") == loginThrottleKey("10.0.0.1", "b@x") {
		t.Fatal("expected different accounts to produce different keys")
	}
	if got := loginThrottleKey("10.0.0.1", ""); got != "ip:10.0.0.1" {
		t.Fatalf("expected ip-only key when account is unknown, got %q", got)
	}
}

func TestLoginThrottleInMemoryMapIsBoundedAndPrefersLockedEntries(t *testing.T) {
	base := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	throttle := newLoginThrottleWithLimit(2, 10*time.Minute, 3)

	// Lock out attacker key first.
	lockedKey := loginThrottleKey("198.51.100.1", "victim@example.test")
	throttle.recordFailure(lockedKey, base)
	throttle.recordFailure(lockedKey, base.Add(time.Second))

	// Fill remaining slots with unlocked single-failure keys, then flood more.
	for i := 0; i < 20; i++ {
		key := loginThrottleKey(fmt.Sprintf("203.0.113.%d", i+1), "probe@example.test")
		throttle.recordFailure(key, base.Add(time.Duration(i+2)*time.Second))
		if len(throttle.entries) > 3 {
			t.Fatalf("map exceeded maxEntries=3: got %d", len(throttle.entries))
		}
	}

	// The actively locked key must survive eviction of unlocked noise.
	if _, ok := throttle.retryAfter(lockedKey, base.Add(time.Minute)); ok {
		t.Fatal("expected locked entry to survive flood of unlocked entries")
	}

	// Once expired, stale entries are garbage-collected before evicting fresh ones.
	later := base.Add(15 * time.Minute)
	freshKey := loginThrottleKey("192.0.2.50", "fresh@example.test")
	throttle.recordFailure(freshKey, later)
	if len(throttle.entries) != 1 {
		t.Fatalf("expected expired entries to be GC'd leaving only fresh entry, got %d", len(throttle.entries))
	}
}

type fakeLoginThrottleStore struct {
	failures map[string]int
	locked   map[string]time.Duration
	failErr  error
	resets   []string
}

func newFakeLoginThrottleStore() *fakeLoginThrottleStore {
	return &fakeLoginThrottleStore{
		failures: make(map[string]int),
		locked:   make(map[string]time.Duration),
	}
}

func (f *fakeLoginThrottleStore) CheckLoginLockout(_ context.Context, key string) (time.Duration, bool, error) {
	if f.failErr != nil {
		return 0, true, f.failErr
	}
	if retry, ok := f.locked[key]; ok {
		return retry, false, nil
	}
	return 0, true, nil
}

func (f *fakeLoginThrottleStore) RecordLoginFailure(_ context.Context, key string, maxFailures int, lockout time.Duration) (bool, error) {
	if f.failErr != nil {
		return false, f.failErr
	}
	f.failures[key]++
	if f.failures[key] >= maxFailures {
		f.locked[key] = lockout
		delete(f.failures, key)
		return true, nil
	}
	return false, nil
}

func (f *fakeLoginThrottleStore) ResetLoginFailures(_ context.Context, key string) error {
	f.resets = append(f.resets, key)
	if f.failErr != nil {
		return f.failErr
	}
	delete(f.failures, key)
	delete(f.locked, key)
	return nil
}

func TestLoginThrottleUsesDistributedStoreAndFallsBackOnError(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	store := newFakeLoginThrottleStore()
	throttle := newLoginThrottle(2, 10*time.Minute)
	throttle.store = store
	key := loginThrottleKey("198.51.100.5", "admin@ohmyrasp.local")

	throttle.fail(ctx, key, now)
	if _, ok := throttle.check(ctx, key, now); !ok {
		t.Fatal("expected single failure not to lock")
	}
	throttle.fail(ctx, key, now)
	if retry, ok := throttle.check(ctx, key, now); ok || retry != 10*time.Minute {
		t.Fatalf("expected distributed store lockout, ok=%v retry=%v", ok, retry)
	}
	if len(throttle.entries) != 0 {
		t.Fatalf("expected distributed store path not to populate in-memory fallback, got %d", len(throttle.entries))
	}

	throttle.succeed(ctx, key)
	if _, ok := throttle.check(ctx, key, now); !ok {
		t.Fatal("expected succeed to clear distributed lockout")
	}

	// Simulate store outage -> bounded in-memory fallback takes over.
	store.failErr = errors.New("valkey down")
	throttle.fail(ctx, key, now)
	throttle.fail(ctx, key, now)
	if _, ok := throttle.check(ctx, key, now); ok {
		t.Fatal("expected in-memory fallback to lock out when store errors")
	}

	// Even after Valkey recovers (with no lockout recorded there), the active
	// local fallback lockout must still be honored until it expires or succeeds.
	store.failErr = nil
	if retry, ok := throttle.check(ctx, key, now.Add(time.Minute)); ok || retry <= 0 {
		t.Fatalf("expected active local lockout to remain enforced after store recovery, ok=%v retry=%v", ok, retry)
	}
	// Once both expire (or succeed resets both), access is restored.
	throttle.succeed(ctx, key)
	if _, ok := throttle.check(ctx, key, now.Add(time.Minute)); !ok {
		t.Fatal("expected succeed to clear both local and distributed lockouts")
	}
}

// The throttle counts a failed sign-in against the account the store looked
// up, and only that one: emails with the same account key (case, surrounding
// white space) share one bucket, and an email that names another account,
// such as a display-name address around the administrator's, is not counted
// against the administrator.
func TestLoginThrottleCountsTheAccountKeyTheStoreLooksUp(t *testing.T) {
	now := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	server := NewServer(testMemoryStore(func() time.Time { return now }), discardLogger())
	server.now = func() time.Time { return now }
	server.loginThrottle = newLoginThrottle(2, 15*time.Minute)
	handler := server.Routes()
	attempt := func(email string, password string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(string(mustJSON(t, map[string]string{"email": email, "password": password}))))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.77:51234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	for i, email := range []string{"One <admin@ohmyrasp.local>", "Two <ADMIN@ohmyrasp.local>", "Three <admin@ohmyrasp.local>"} {
		if code := attempt(email, "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("display-name attempt %d: expected 401, got %d", i+1, code)
		}
	}
	if code := attempt("admin@ohmyrasp.local", "change-me"); code != http.StatusOK {
		t.Fatalf("failures against other account keys must not lock the administrator, got %d", code)
	}

	if code := attempt("ADMIN@ohmyrasp.local", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("case variant: expected 401, got %d", code)
	}
	if code := attempt(" admin@OHMYRASP.local\n", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("padded variant: expected 401, got %d", code)
	}
	if code := attempt("admin@ohmyrasp.local", "change-me"); code != http.StatusTooManyRequests {
		t.Fatalf("failures with the administrator's account key must lock it, got %d", code)
	}
}

func TestLoginThrottleIgnoresUntrustedXFFSpoofing(t *testing.T) {
	now := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
	server := NewServer(testMemoryStore(func() time.Time { return now }), discardLogger())
	server.now = func() time.Time { return now }
	server.loginThrottle = newLoginThrottle(2, 15*time.Minute)
	handler := server.Routes()

	attempt := func(xff string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"admin@ohmyrasp.local","password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.9:51234"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := attempt("203.0.113.1"); code != http.StatusUnauthorized {
		t.Fatalf("attempt 1: expected 401, got %d", code)
	}
	if code := attempt("203.0.113.2"); code != http.StatusUnauthorized {
		t.Fatalf("attempt 2: expected 401, got %d", code)
	}
	if code := attempt("203.0.113.3"); code != http.StatusTooManyRequests {
		t.Fatalf("attempt 3 with rotated spoofed XFF: expected 429 lockout, got %d", code)
	}
}
