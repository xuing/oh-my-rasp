package valkey

import (
	"context"
	"reflect"
	"testing"
	"time"

	valkeygo "github.com/valkey-io/valkey-go"
)

func TestCacheKeyNamespace(t *testing.T) {
	cache := &Cache{keyPrefix: keyRoot}
	if got := cache.key(sessionPrefix + "abc"); got != "ohmyrasp:session:abc" {
		t.Fatalf("default session key changed: %q", got)
	}
	if got := cache.agentPolicyKey("3", "agt_1"); got != "ohmyrasp:agent-policy:3:agt_1" {
		t.Fatalf("default policy key changed: %q", got)
	}
	if got := cache.key(policyCacheEpoch); got != "ohmyrasp:agent-policy:epoch" {
		t.Fatalf("default epoch key changed: %q", got)
	}
	if got := cache.key(rateLimitKeyPrefix + "login"); got != "ohmyrasp:ratelimit:login" {
		t.Fatalf("default rate-limit key changed: %q", got)
	}

	cache.WithKeyNamespace(" :tenant-a: ")
	if got := cache.key(policyCacheEpoch); got != "ohmyrasp:tenant-a:agent-policy:epoch" {
		t.Fatalf("namespaced epoch key: %q", got)
	}
	if got := cache.agentPolicyKey("0", "agt_1"); got != "ohmyrasp:tenant-a:agent-policy:0:agt_1" {
		t.Fatalf("namespaced policy key: %q", got)
	}

	cache.WithKeyNamespace("")
	if got := cache.key(sessionPrefix + "abc"); got != "ohmyrasp:session:abc" {
		t.Fatalf("empty namespace should restore default keys: %q", got)
	}
}

func TestCacheAllowExecutesAtomicLuaScript(t *testing.T) {
	var gotScript *valkeygo.Lua
	var gotKeys []string
	var gotArgs []string
	var callCount int64

	cache := &Cache{
		keyPrefix: keyRoot,
		evalInts: func(_ context.Context, script *valkeygo.Lua, keys []string, args []string) ([]int64, error) {
			gotScript = script
			gotKeys = append([]string(nil), keys...)
			gotArgs = append([]string(nil), args...)
			callCount++
			return []int64{callCount, 42500}, nil
		},
	}
	cache.WithKeyNamespace("prod")

	first, err := cache.Allow(context.Background(), "agent:agt_1", 2, time.Minute)
	if err != nil {
		t.Fatalf("first allow: %v", err)
	}
	if gotScript != rateLimitAllowScript {
		t.Fatal("expected Allow to execute rateLimitAllowScript")
	}
	if !reflect.DeepEqual(gotKeys, []string{"ohmyrasp:prod:ratelimit:agent:agt_1"}) {
		t.Fatalf("unexpected Lua KEYS: %#v", gotKeys)
	}
	if !reflect.DeepEqual(gotArgs, []string{"60000"}) {
		t.Fatalf("unexpected Lua ARGV: %#v", gotArgs)
	}
	if !first.Allowed || first.Limit != 2 || first.Remaining != 1 || first.RetryAfter != 42500*time.Millisecond {
		t.Fatalf("unexpected first decision: %#v", first)
	}

	second, err := cache.Allow(context.Background(), "agent:agt_1", 2, time.Minute)
	if err != nil {
		t.Fatalf("second allow: %v", err)
	}
	if !second.Allowed || second.Remaining != 0 {
		t.Fatalf("unexpected second decision: %#v", second)
	}

	third, err := cache.Allow(context.Background(), "agent:agt_1", 2, time.Minute)
	if err != nil {
		t.Fatalf("third allow: %v", err)
	}
	if third.Allowed || third.Remaining != 0 || third.RetryAfter != 42500*time.Millisecond {
		t.Fatalf("unexpected third decision: %#v", third)
	}
}

func TestCacheRecordLoginFailureExecutesAtomicLuaScript(t *testing.T) {
	var gotScript *valkeygo.Lua
	var gotKeys []string
	var gotArgs []string
	var count int64

	cache := &Cache{
		keyPrefix: keyRoot,
		evalInts: func(_ context.Context, script *valkeygo.Lua, keys []string, args []string) ([]int64, error) {
			gotScript = script
			gotKeys = append([]string(nil), keys...)
			gotArgs = append([]string(nil), args...)
			count++
			if count >= 3 {
				return []int64{count, 1}, nil
			}
			return []int64{count, 0}, nil
		},
	}

	locked, err := cache.RecordLoginFailure(context.Background(), "ip:1.2.3.4|acct:a@b", 3, 15*time.Minute)
	if err != nil {
		t.Fatalf("record login failure 1: %v", err)
	}
	if locked {
		t.Fatal("expected first failure not to lock")
	}
	if gotScript != loginThrottleFailureScript {
		t.Fatal("expected RecordLoginFailure to execute loginThrottleFailureScript")
	}
	wantKeys := []string{
		"ohmyrasp:login-throttle:{ip:1.2.3.4|acct:a@b}:fail",
		"ohmyrasp:login-throttle:{ip:1.2.3.4|acct:a@b}:lock",
	}
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Fatalf("unexpected Lua KEYS: %#v, want %#v", gotKeys, wantKeys)
	}
	if !reflect.DeepEqual(gotArgs, []string{"3", "900000"}) {
		t.Fatalf("unexpected Lua ARGV: %#v", gotArgs)
	}

	if _, err := cache.RecordLoginFailure(context.Background(), "ip:1.2.3.4|acct:a@b", 3, 15*time.Minute); err != nil {
		t.Fatalf("record login failure 2: %v", err)
	}
	locked, err = cache.RecordLoginFailure(context.Background(), "ip:1.2.3.4|acct:a@b", 3, 15*time.Minute)
	if err != nil {
		t.Fatalf("record login failure 3: %v", err)
	}
	if !locked {
		t.Fatal("expected third failure to lock")
	}

	// Braces in caller keys must be sanitized so fail and lock stay in one Cluster hash slot.
	failKey, lockKey := cache.loginThrottleKeys("ip:1.2.3.4|acct:a}b{c@example.test")
	wantFail := "ohmyrasp:login-throttle:{ip:1.2.3.4|acct:a_b_c@example.test}:fail"
	wantLock := "ohmyrasp:login-throttle:{ip:1.2.3.4|acct:a_b_c@example.test}:lock"
	if failKey != wantFail || lockKey != wantLock {
		t.Fatalf("unexpected sanitized cluster keys: fail=%q lock=%q", failKey, lockKey)
	}
}
