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
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	cache := newMemorySessionCache()
	token := "ses_logout_test_token"
	tokenHash := hashSecret(token)
	_ = cache.SetSessionUser(context.Background(), tokenHash, control.User{
		ID:    "usr_ops",
		Email: "ops@example.test",
		Roles: []control.Role{control.RoleAdmin},
	}, time.Hour)

	capturedLeaseDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "DELETE FROM sessions") {
			return &sliceRows{
				cols: []string{"user_id"},
				rows: [][]driver.Value{{"usr_ops"}},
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
	for _, op := range capturedLeaseDriver.ops {
		if op.kind == "query" && strings.Contains(op.query, "delete from sessions where token_hash = $1") {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Fatalf("expected DELETE FROM sessions query, got %+v", capturedLeaseDriver.ops)
	}
}

func TestPostgresUpdateUserRoleChangeRevokesValkeySessions(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	t.Run("role downgrade revokes DB sessions and evicts Valkey cache", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		cache := newMemorySessionCache()
		activeHash := hashSecret("ses_admin_before_downgrade")
		_ = cache.SetSessionUser(context.Background(), activeHash, control.User{
			ID:    "usr_ops",
			Email: "ops@example.test",
			Roles: []control.Role{control.RoleAdmin},
		}, time.Hour)

		capturedLeaseDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
			lower := strings.ToLower(query)
			if strings.Contains(lower, "select to_json(roles)::text") {
				return &sliceRows{
					cols: []string{"roles"},
					rows: [][]driver.Value{{`["admin"]`}},
				}, nil
			}
			if strings.Contains(lower, "update users") {
				return &sliceRows{
					cols: []string{"id", "email", "name", "password_hash", "roles", "created_at", "updated_at", "disabled_at", "scope"},
					rows: [][]driver.Value{{
						"usr_ops", "ops@example.test", "Ops", "hash", `["viewer"]`, now, now, nil, "null",
					}},
				}, nil
			}
			if strings.Contains(lower, "select token_hash") {
				return &sliceRows{
					cols: []string{"token_hash"},
					rows: [][]driver.Value{{activeHash}},
				}, nil
			}
			return &sliceRows{cols: []string{"ok"}}, nil
		}

		store := NewStore(db, func() time.Time { return now }).WithSessionCache(cache)
		updated, err := store.UpdateUser(context.Background(), "usr_admin", "usr_ops", control.User{
			Name:  "Ops",
			Roles: []control.Role{control.RoleViewer},
		})
		if err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if len(updated.Roles) != 1 || updated.Roles[0] != control.RoleViewer {
			t.Fatalf("unexpected updated roles: %+v", updated.Roles)
		}
		if _, found, _ := cache.GetSessionUser(context.Background(), activeHash); found {
			t.Fatal("expected cached Valkey session to be evicted immediately on role downgrade")
		}
		if len(cache.deleted) != 1 || cache.deleted[0] != activeHash {
			t.Fatalf("expected DeleteSession(%s), got %v", activeHash, cache.deleted)
		}

		var sawRevokeUpdate bool
		for _, op := range capturedLeaseDriver.ops {
			if op.kind == "exec" && strings.Contains(op.query, "update sessions set revoked_at = $2 where user_id = $1") {
				sawRevokeUpdate = true
			}
		}
		if !sawRevokeUpdate {
			t.Fatalf("expected UPDATE sessions SET revoked_at on role change, got %+v", capturedLeaseDriver.ops)
		}
	})

	t.Run("unchanged roles keep sessions intact", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		cache := newMemorySessionCache()
		activeHash := hashSecret("ses_unchanged_roles")
		_ = cache.SetSessionUser(context.Background(), activeHash, control.User{
			ID:    "usr_ops",
			Email: "ops@example.test",
			Roles: []control.Role{control.RoleViewer},
		}, time.Hour)

		capturedLeaseDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
			lower := strings.ToLower(query)
			if strings.Contains(lower, "select to_json(roles)::text") {
				return &sliceRows{
					cols: []string{"roles"},
					rows: [][]driver.Value{{`["viewer"]`}},
				}, nil
			}
			if strings.Contains(lower, "update users") {
				return &sliceRows{
					cols: []string{"id", "email", "name", "password_hash", "roles", "created_at", "updated_at", "disabled_at", "scope"},
					rows: [][]driver.Value{{
						"usr_ops", "ops@example.test", "Ops Renamed", "hash", `["viewer"]`, now, now, nil, "null",
					}},
				}, nil
			}
			return &sliceRows{cols: []string{"ok"}}, nil
		}

		store := NewStore(db, func() time.Time { return now }).WithSessionCache(cache)
		if _, err := store.UpdateUser(context.Background(), "usr_admin", "usr_ops", control.User{
			Name:  "Ops Renamed",
			Roles: []control.Role{control.RoleViewer},
		}); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if _, found, _ := cache.GetSessionUser(context.Background(), activeHash); !found {
			t.Fatal("expected cached Valkey session to remain when roles and status did not change")
		}
	})
}

func TestPostgresUserForTokenIsAuthoritativeOverStaleValkeyCache(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	t.Run("revoked session in PG fails closed even when Valkey retains stale entry", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		cache := newMemorySessionCache()
		token := "ses_stale_valkey_revoked"
		tokenHash := hashSecret(token)
		_ = cache.SetSessionUser(context.Background(), tokenHash, control.User{
			ID:    "usr_ops",
			Email: "ops@example.test",
			Roles: []control.Role{control.RoleAdmin},
		}, time.Hour)

		capturedLeaseDriver.queryHandler = func(string, []driver.NamedValue) (driver.Rows, error) {
			// PG returns 0 rows (session revoked or logged out).
			return &sliceRows{
				cols: []string{"id", "email", "name", "password_hash", "roles", "created_at", "updated_at", "disabled_at", "scope"},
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
		db := openLeaseCaptureDB(t)
		cache := newMemorySessionCache()
		token := "ses_stale_valkey_role"
		tokenHash := hashSecret(token)
		_ = cache.SetSessionUser(context.Background(), tokenHash, control.User{
			ID:    "usr_ops",
			Email: "ops@example.test",
			Roles: []control.Role{control.RoleAdmin},
		}, time.Hour)

		capturedLeaseDriver.queryHandler = func(string, []driver.NamedValue) (driver.Rows, error) {
			return &sliceRows{
				cols: []string{"id", "email", "name", "password_hash", "roles", "created_at", "updated_at", "disabled_at", "scope"},
				rows: [][]driver.Value{{
					"usr_ops", "ops@example.test", "Ops", "hash", `["viewer"]`, now, now, nil, "null",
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
