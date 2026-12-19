package valkey

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func TestCacheIntegrationValkeyWorkflow(t *testing.T) {
	addr := os.Getenv("OHMYRASP_VALKEY_TEST_ADDR")
	if addr == "" {
		t.Skip("set OHMYRASP_VALKEY_TEST_ADDR to run valkey integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	suffix := time.Now().UnixNano()
	// `go test ./...` runs packages in parallel and the postgres integration
	// tests share this Valkey; namespace the keys so their writes cannot
	// collide with the entries this test writes.
	cache, err := New(addr, os.Getenv("OHMYRASP_VALKEY_TEST_USERNAME"), os.Getenv("OHMYRASP_VALKEY_TEST_PASSWORD"))
	if err != nil {
		t.Fatalf("new cache: %v", err)
	}
	defer cache.Close()
	cache.WithKeyNamespace(fmt.Sprintf("test:valkey:%d", suffix))
	if err := cache.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	other, err := New(addr, os.Getenv("OHMYRASP_VALKEY_TEST_USERNAME"), os.Getenv("OHMYRASP_VALKEY_TEST_PASSWORD"))
	if err != nil {
		t.Fatalf("new other cache: %v", err)
	}
	defer other.Close()
	other.WithKeyNamespace(fmt.Sprintf("test:valkey-other:%d", suffix))

	sessionHash := fmt.Sprintf("session_%d", suffix)
	user := control.User{
		ID:        "usr_cache",
		Email:     "cache@example.test",
		Name:      "Cache User",
		Roles:     []control.Role{control.RoleAdmin},
		CreatedAt: time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC),
	}
	if err := cache.SetSessionUser(ctx, sessionHash, user, time.Minute); err != nil {
		t.Fatalf("set session user: %v", err)
	}
	gotUser, found, err := cache.GetSessionUser(ctx, sessionHash)
	if err != nil {
		t.Fatalf("get session user: %v", err)
	}
	if !found || gotUser.ID != user.ID || gotUser.PasswordHash != "" {
		t.Fatalf("unexpected cached user found=%v user=%#v", found, gotUser)
	}
	if err := cache.DeleteSession(ctx, sessionHash); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, found, err := cache.GetSessionUser(ctx, sessionHash); err != nil || found {
		t.Fatalf("expected deleted session miss, found=%v err=%v", found, err)
	}

	if err := cache.SetSessionUser(ctx, sessionHash, user, time.Minute); err != nil {
		t.Fatalf("set session user again: %v", err)
	}
	if _, found, err := other.GetSessionUser(ctx, sessionHash); err != nil || found {
		t.Fatalf("a session leaked into another namespace, found=%v err=%v", found, err)
	}

	rateKey := fmt.Sprintf("rate_%d", suffix)
	first, err := cache.Allow(ctx, rateKey, 2, time.Minute)
	if err != nil {
		t.Fatalf("rate first: %v", err)
	}
	second, err := cache.Allow(ctx, rateKey, 2, time.Minute)
	if err != nil {
		t.Fatalf("rate second: %v", err)
	}
	third, err := cache.Allow(ctx, rateKey, 2, time.Minute)
	if err != nil {
		t.Fatalf("rate third: %v", err)
	}
	if !first.Allowed || !second.Allowed || third.Allowed || third.Remaining != 0 {
		t.Fatalf("unexpected rate decisions: %#v %#v %#v", first, second, third)
	}

	throttleKey := fmt.Sprintf("ip:198.51.100.1|acct:user_%d@example.test", suffix)
	if _, allowed, err := cache.CheckLoginLockout(ctx, throttleKey); err != nil || !allowed {
		t.Fatalf("expected unlocked login initially, allowed=%v err=%v", allowed, err)
	}
	if locked, err := cache.RecordLoginFailure(ctx, throttleKey, 2, time.Minute); err != nil || locked {
		t.Fatalf("expected first failure unlocked, locked=%v err=%v", locked, err)
	}
	if locked, err := cache.RecordLoginFailure(ctx, throttleKey, 2, time.Minute); err != nil || !locked {
		t.Fatalf("expected second failure locked, locked=%v err=%v", locked, err)
	}
	if retry, allowed, err := cache.CheckLoginLockout(ctx, throttleKey); err != nil || allowed || retry <= 0 {
		t.Fatalf("expected locked login with positive retry, allowed=%v retry=%v err=%v", allowed, retry, err)
	}
	if err := cache.ResetLoginFailures(ctx, throttleKey); err != nil {
		t.Fatalf("reset login failures: %v", err)
	}
	if _, allowed, err := cache.CheckLoginLockout(ctx, throttleKey); err != nil || !allowed {
		t.Fatalf("expected unlocked login after reset, allowed=%v err=%v", allowed, err)
	}
}
