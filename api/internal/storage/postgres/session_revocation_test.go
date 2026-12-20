package postgres

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type memorySessionCache struct {
	mu      sync.Mutex
	entries map[string]control.User
	deleted []string
}

func newMemorySessionCache() *memorySessionCache {
	return &memorySessionCache{entries: map[string]control.User{}}
}

func (c *memorySessionCache) GetSessionUser(_ context.Context, tokenHash string) (control.User, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u, ok := c.entries[tokenHash]
	return u, ok, nil
}

func (c *memorySessionCache) SetSessionUser(_ context.Context, tokenHash string, user control.User, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[tokenHash] = user
	return nil
}

func (c *memorySessionCache) DeleteSession(_ context.Context, tokenHash string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, tokenHash)
	c.deleted = append(c.deleted, tokenHash)
	return nil
}

func TestPostgresLogoutDeletesSessionFromDBAndValkeyCache(t *testing.T) {
	db := openCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	cache := newMemorySessionCache()
	token := "ses_logout_test_token"
	tokenHash := hashSecret(token)
	_ = cache.SetSessionUser(context.Background(), tokenHash, control.User{
		ID:    "usr_ops",
		Email: "ops@example.test",
		Roles: []control.Role{control.RoleAdmin},
	}, time.Hour)

	capturedDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "DELETE FROM sessions") {
			return &sliceRows{
				cols: []string{"id", "email", "name"},
				rows: [][]driver.Value{{"usr_ops", "ops@example.test", "Ops"}},
			}, nil
		}
		return &sliceRows{cols: []string{"ok"}}, nil
	}

	store := NewStore(db, func() time.Time { return now }).WithSessionCache(cache)
	if err := store.Logout(context.Background(), token); err != nil {
		t.Fatalf("Logout: %v", err)
	}

	if _, found, _ := cache.GetSessionUser(context.Background(), tokenHash); found {
		t.Fatal("expected cached Valkey session to be deleted on Logout")
	}
	if len(cache.deleted) != 1 || cache.deleted[0] != tokenHash {
		t.Fatalf("expected DeleteSession(%s), got %v", tokenHash, cache.deleted)
	}

	var sawDelete bool
	for _, op := range capturedDriver.ops {
		if strings.HasPrefix(op.query, "delete from sessions s using users u where s.token_hash = $1") {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Fatalf("expected DELETE FROM sessions query, got %+v", capturedDriver.ops)
	}
}

func TestPostgresUserForTokenIsAuthoritativeOverStaleValkeyCache(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	t.Run("revoked session in PG fails closed even when Valkey retains stale entry", func(t *testing.T) {
		db := openCaptureDB(t)
		cache := newMemorySessionCache()
		token := "ses_stale_valkey_revoked"
		tokenHash := hashSecret(token)
		_ = cache.SetSessionUser(context.Background(), tokenHash, control.User{
			ID:    "usr_ops",
			Email: "ops@example.test",
			Roles: []control.Role{control.RoleAdmin},
		}, time.Hour)

		capturedDriver.queryHandler = func(string, []driver.NamedValue) (driver.Rows, error) {
			// PG returns 0 rows (session revoked or logged out).
			return &sliceRows{
				cols: []string{"id", "email", "name", "password_hash", "roles", "created_at", "updated_at", "disabled_at", "last_login_at", "scope"},
			}, nil
		}

		store := NewStore(db, func() time.Time { return now }).WithSessionCache(cache)
		if _, err := store.UserForToken(context.Background(), token); !errors.Is(err, control.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized when PG rejects session despite stale Valkey entry, got %v", err)
		}
		if _, found, _ := cache.GetSessionUser(context.Background(), tokenHash); found {
			t.Fatal("expected stale Valkey cache entry to be evicted after PG rejection")
		}
	})

	t.Run("role change in PG overrides stale Valkey cached admin role", func(t *testing.T) {
		db := openCaptureDB(t)
		cache := newMemorySessionCache()
		token := "ses_stale_valkey_role"
		tokenHash := hashSecret(token)
		_ = cache.SetSessionUser(context.Background(), tokenHash, control.User{
			ID:    "usr_ops",
			Email: "ops@example.test",
			Roles: []control.Role{control.RoleAdmin},
		}, time.Hour)

		capturedDriver.queryHandler = func(string, []driver.NamedValue) (driver.Rows, error) {
			return &sliceRows{
				cols: []string{"id", "revision", "email", "name", "password_hash", "roles", "created_at", "updated_at", "disabled_at", "last_login_at", "scope"},
				rows: [][]driver.Value{{
					"usr_ops", int64(1), "ops@example.test", "Ops", "hash", `["viewer"]`, now, now, nil, nil, `"all"`,
				}},
			}, nil
		}

		store := NewStore(db, func() time.Time { return now }).WithSessionCache(cache)
		user, err := store.UserForToken(context.Background(), token)
		if err != nil {
			t.Fatalf("UserForToken: %v", err)
		}
		if len(user.Roles) != 1 || user.Roles[0] != control.RoleViewer {
			t.Fatalf("expected authoritative PG role viewer (not stale Valkey admin), got %+v", user.Roles)
		}
	})
}
