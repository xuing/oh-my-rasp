package valkey

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/testenv"
)

func TestCacheIntegrationValkeyWorkflow(t *testing.T) {
	addr := testenv.Require(t, testenv.ValkeyAddr)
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

	rateKey := fmt.Sprintf("rate_%d", suffix)
	roomFor := func(want bool, when string) {
		t.Helper()
		if room, err := cache.Room(ctx, rateKey, 2, time.Minute); err != nil || room.Allowed != want {
			t.Fatalf("room %s: got %#v (%v), want allowed %v", when, room, err, want)
		}
	}
	roomFor(true, "before any request")
	roomFor(true, "asked twice, which counts nothing")
	first, err := cache.Allow(ctx, rateKey, 2, time.Minute)
	if err != nil {
		t.Fatalf("rate first: %v", err)
	}
	roomFor(true, "for the last request")
	second, err := cache.Allow(ctx, rateKey, 2, time.Minute)
	if err != nil {
		t.Fatalf("rate second: %v", err)
	}
	roomFor(false, "at the limit")
	third, err := cache.Allow(ctx, rateKey, 2, time.Minute)
	if err != nil {
		t.Fatalf("rate third: %v", err)
	}
	if !first.Allowed || !second.Allowed || third.Allowed || third.Remaining != 0 {
		t.Fatalf("unexpected rate decisions: %#v %#v %#v", first, second, third)
	}
	if elsewhere, err := other.Allow(ctx, rateKey, 2, time.Minute); err != nil || !elsewhere.Allowed {
		t.Fatalf("another namespace shares the count: %#v (%v)", elsewhere, err)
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
