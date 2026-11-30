package valkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	valkeygo "github.com/valkey-io/valkey-go"
)

const (
	keyRoot             = "ohmyrasp:"
	sessionPrefix       = "session:"
	agentPolicyPrefix   = "agent-policy:"
	policyCacheEpoch    = "agent-policy:epoch"
	rateLimitKeyPrefix  = "ratelimit:"
	loginThrottlePrefix = "login-throttle:"
)

var (
	rateLimitAllowScript = valkeygo.NewLuaScript(`
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  pttl = tonumber(ARGV[1])
end
return {count, pttl}
`)

	loginThrottleFailureScript = valkeygo.NewLuaScript(`
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
if count >= tonumber(ARGV[1]) then
  redis.call('SET', KEYS[2], '1', 'PX', ARGV[2])
  redis.call('DEL', KEYS[1])
  return {count, 1}
end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return {count, 0}
`)
)

type Cache struct {
	client valkeygo.Client
	// keyPrefix is prepended to every key: "ohmyrasp:" by default,
	// "ohmyrasp:<namespace>:" after WithKeyNamespace.
	keyPrefix string
	// evalInts overrides Lua script execution in unit tests without a live Valkey.
	evalInts func(ctx context.Context, script *valkeygo.Lua, keys []string, args []string) ([]int64, error)
}

func New(addr string, username string, password string) (*Cache, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("valkey address is required")
	}
	client, err := valkeygo.NewClient(valkeygo.ClientOption{
		InitAddress: []string{addr},
		Username:    username,
		Password:    password,
	})
	if err != nil {
		return nil, err
	}
	return &Cache{client: client, keyPrefix: keyRoot}, nil
}

// WithKeyNamespace scopes every key this cache reads or writes (sessions,
// cached agent policies, the policy invalidation epoch and rate-limit
// counters) under "ohmyrasp:<namespace>:", so independent users of one Valkey
// (e.g. concurrently running integration-test packages) cannot observe each
// other's invalidations. An empty namespace keeps the default "ohmyrasp:" keys.
func (c *Cache) WithKeyNamespace(namespace string) *Cache {
	namespace = strings.Trim(strings.TrimSpace(namespace), ":")
	if namespace == "" {
		c.keyPrefix = keyRoot
	} else {
		c.keyPrefix = keyRoot + namespace + ":"
	}
	return c
}

func (c *Cache) key(suffix string) string {
	return c.keyPrefix + suffix
}

func (c *Cache) Close() {
	if c != nil && c.client != nil {
		c.client.Close()
	}
}

func (c *Cache) Ping(ctx context.Context) error {
	return c.client.Do(ctx, c.client.B().Ping().Build()).Error()
}

func (c *Cache) GetSessionUser(ctx context.Context, tokenHash string) (control.User, bool, error) {
	var user control.User
	found, err := c.getJSON(ctx, c.key(sessionPrefix+tokenHash), &user)
	return user, found, err
}

func (c *Cache) SetSessionUser(ctx context.Context, tokenHash string, user control.User, ttl time.Duration) error {
	return c.setJSON(ctx, c.key(sessionPrefix+tokenHash), user, ttl)
}

func (c *Cache) DeleteSession(ctx context.Context, tokenHash string) error {
	return c.client.Do(ctx, c.client.B().Del().Key(c.key(sessionPrefix+tokenHash)).Build()).Error()
}

// GetAgentPolicy looks up the cached policy for agentID under the current
// invalidation epoch and also returns that epoch. On a miss, callers pass the
// epoch back to SetAgentPolicy so a value loaded from the database is stored
// under the epoch observed before the load: if an invalidation lands while the
// load runs, the (possibly stale) value goes to the retired epoch and is never
// served.
func (c *Cache) GetAgentPolicy(ctx context.Context, agentID string) (control.PolicyVersion, string, bool, error) {
	var policy control.PolicyVersion
	epoch, err := c.policyEpoch(ctx)
	if err != nil {
		return control.PolicyVersion{}, "", false, err
	}
	found, err := c.getJSON(ctx, c.agentPolicyKey(epoch, agentID), &policy)
	return policy, epoch, found, err
}

func (c *Cache) SetAgentPolicy(ctx context.Context, agentID string, epoch string, policy control.PolicyVersion, ttl time.Duration) error {
	return c.setJSON(ctx, c.agentPolicyKey(epoch, agentID), policy, ttl)
}

func (c *Cache) InvalidateAgentPolicies(ctx context.Context) error {
	return c.client.Do(ctx, c.client.B().Incr().Key(c.key(policyCacheEpoch)).Build()).Error()
}

func (c *Cache) Allow(ctx context.Context, key string, limit int64, window time.Duration) (control.RateLimitDecision, error) {
	if limit <= 0 || window <= 0 {
		return control.RateLimitDecision{Allowed: true, Limit: limit, Remaining: math.MaxInt64}, nil
	}
	cacheKey := c.key(rateLimitKeyPrefix + key)
	windowMs := maxInt64(1, window.Milliseconds())
	values, err := c.execLuaInts(ctx, rateLimitAllowScript, []string{cacheKey}, []string{strconv.FormatInt(windowMs, 10)})
	if err != nil {
		return control.RateLimitDecision{}, err
	}
	if len(values) < 2 {
		return control.RateLimitDecision{}, fmt.Errorf("unexpected rate limit script result length: %d", len(values))
	}
	count, pttl := values[0], values[1]
	remaining := limit - count
	if remaining < 0 {
		remaining = 0
	}
	retryAfter := window
	if pttl > 0 {
		retryAfter = time.Duration(pttl) * time.Millisecond
	}
	return control.RateLimitDecision{
		Allowed:    count <= limit,
		Limit:      limit,
		Remaining:  remaining,
		RetryAfter: retryAfter,
	}, nil
}

func (c *Cache) loginThrottleKeys(key string) (failKey string, lockKey string) {
	// Place the normalized key inside a Valkey Cluster hash tag so both keys
	// map to the same hash slot for multi-key Lua scripts and DEL commands.
	tag := strings.NewReplacer("{", "_", "}", "_").Replace(key)
	prefix := c.key(loginThrottlePrefix)
	return prefix + "{" + tag + "}:fail", prefix + "{" + tag + "}:lock"
}

func (c *Cache) CheckLoginLockout(ctx context.Context, key string) (time.Duration, bool, error) {
	_, lockKey := c.loginThrottleKeys(key)
	pttl, err := c.client.Do(ctx, c.client.B().Pttl().Key(lockKey).Build()).ToInt64()
	if err != nil {
		return 0, true, err
	}
	if pttl > 0 {
		return time.Duration(pttl) * time.Millisecond, false, nil
	}
	return 0, true, nil
}

func (c *Cache) RecordLoginFailure(ctx context.Context, key string, maxFailures int, lockout time.Duration) (bool, error) {
	if maxFailures <= 0 || lockout <= 0 {
		return false, nil
	}
	failKey, lockKey := c.loginThrottleKeys(key)
	lockoutMs := maxInt64(1, lockout.Milliseconds())
	values, err := c.execLuaInts(
		ctx,
		loginThrottleFailureScript,
		[]string{failKey, lockKey},
		[]string{strconv.Itoa(maxFailures), strconv.FormatInt(lockoutMs, 10)},
	)
	if err != nil {
		return false, err
	}
	if len(values) < 2 {
		return false, fmt.Errorf("unexpected login throttle script result length: %d", len(values))
	}
	return values[1] == 1, nil
}

func (c *Cache) ResetLoginFailures(ctx context.Context, key string) error {
	failKey, lockKey := c.loginThrottleKeys(key)
	return c.client.Do(ctx, c.client.B().Del().Key(failKey, lockKey).Build()).Error()
}

func (c *Cache) execLuaInts(ctx context.Context, script *valkeygo.Lua, keys []string, args []string) ([]int64, error) {
	if c.evalInts != nil {
		return c.evalInts(ctx, script, keys, args)
	}
	return script.Exec(ctx, c.client, keys, args).AsIntSlice()
}

func (c *Cache) getJSON(ctx context.Context, key string, out any) (bool, error) {
	value, err := c.client.Do(ctx, c.client.B().Get().Key(key).Build()).ToString()
	if valkeygo.IsValkeyNil(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal([]byte(value), out); err != nil {
		return false, err
	}
	return true, nil
}

func (c *Cache) setJSON(ctx context.Context, key string, value any, ttl time.Duration) error {
	if ttl <= 0 {
		return nil
	}
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return c.client.Do(ctx, c.client.B().Set().Key(key).Value(string(body)).Ex(ttl).Build()).Error()
}

func (c *Cache) policyEpoch(ctx context.Context) (string, error) {
	epoch, err := c.client.Do(ctx, c.client.B().Get().Key(c.key(policyCacheEpoch)).Build()).ToString()
	if valkeygo.IsValkeyNil(err) {
		return "0", nil
	}
	return epoch, err
}

func (c *Cache) agentPolicyKey(epoch string, agentID string) string {
	return fmt.Sprintf("%s%s:%s", c.key(agentPolicyPrefix), epoch, agentID)
}

func maxInt64(left int64, right int64) int64 {
	if left > right {
		return left
	}
	return right
}
