package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/pgtest"
	pgstore "github.com/ohmyrasp/control-plane/internal/storage/postgres"
)

func TestBuildStoreRequiresExplicitMemoryModeWithoutPostgresDSN(t *testing.T) {
	t.Setenv("OHMYRASP_STORE", "")
	t.Setenv("OHMYRASP_POSTGRES_DSN", "")
	t.Setenv("OHMYRASP_CLICKHOUSE_DSN", "")
	t.Setenv("OHMYRASP_VALKEY_ADDR", "")
	t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD", "memory-test-admin-password")

	store, limiter, cleanup, err := buildStore(context.Background(), testLogger())
	if err == nil {
		cleanup()
		t.Fatalf("expected missing postgres dsn error, got store=%T limiter=%T", store, limiter)
	}
	if !strings.Contains(err.Error(), "OHMYRASP_POSTGRES_DSN is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBuildStoreAllowsExplicitMemoryMode(t *testing.T) {
	t.Setenv("OHMYRASP_STORE", "memory")
	t.Setenv("OHMYRASP_POSTGRES_DSN", "")
	t.Setenv("OHMYRASP_CLICKHOUSE_DSN", "")
	t.Setenv("OHMYRASP_VALKEY_ADDR", "")
	t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD", "memory-test-admin-password")

	store, limiter, cleanup, err := buildStore(context.Background(), testLogger())
	defer cleanup()
	if err != nil {
		t.Fatalf("build memory store: %v", err)
	}
	if store == nil {
		t.Fatal("expected store")
	}
	if limiter != nil {
		t.Fatalf("expected no limiter without valkey, got %T", limiter)
	}
}

func TestBuildStoreRejectsUnknownStoreMode(t *testing.T) {
	t.Setenv("OHMYRASP_STORE", "demo")
	t.Setenv("OHMYRASP_POSTGRES_DSN", "")
	t.Setenv("OHMYRASP_CLICKHOUSE_DSN", "")
	t.Setenv("OHMYRASP_VALKEY_ADDR", "")

	_, _, cleanup, err := buildStore(context.Background(), testLogger())
	defer cleanup()
	if err == nil || !strings.Contains(err.Error(), "OHMYRASP_STORE") {
		t.Fatalf("expected store mode error, got %v", err)
	}
}

// Both stores create the first administrator only with an email an account
// can hold: one holding a control character, a trailing line break
// included, or U+FFFD, no @, or more than 254 characters, stops the server
// at startup, naming the
// setting, before any store is built.
func TestBuildStoreRefusesABootstrapEmailNoAccountCanHold(t *testing.T) {
	t.Setenv("OHMYRASP_POSTGRES_DSN", "postgres://never-dialed.invalid/ohmyrasp")
	t.Setenv("OHMYRASP_CLICKHOUSE_DSN", "")
	t.Setenv("OHMYRASP_VALKEY_ADDR", "")
	t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD", "main-test-admin-password")
	for _, mode := range []string{"memory", "postgres"} {
		for _, email := range []string{"admin@example.test\n", "admin\x1b@example.test", "admin@example.test\ufffd", "admin.example.test", strings.Repeat("a", 243) + "@example.test"} {
			t.Setenv("OHMYRASP_STORE", mode)
			t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_EMAIL", email)
			_, _, cleanup, err := buildStore(context.Background(), testLogger())
			cleanup()
			if err == nil || !strings.Contains(err.Error(), "OHMYRASP_BOOTSTRAP_ADMIN_EMAIL must be an email address") {
				t.Errorf("%s store with bootstrap email %q: expected a startup error naming the setting, got %v", mode, email, err)
			}
		}
	}
}

// scratchPostgresDSN returns a DSN whose search_path is a fresh schema of the
// integration database, dropped when the test ends.
func scratchPostgresDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	owner, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	if err := pgtest.EnsureCitext(t.Context(), owner, migrations.PostgresMigrationLockID); err != nil {
		t.Fatalf("install citext: %v", err)
	}
	schema := fmt.Sprintf("main_test_%d", time.Now().UnixNano())
	if _, err := owner.ExecContext(t.Context(), `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = owner.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		_ = owner.Close()
	})
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	return dsn + separator + "search_path=" + schema + ",public"
}

func TestBuildStoreNeedsTheBootstrapPasswordOnlyToInitializePostgres(t *testing.T) {
	t.Setenv("OHMYRASP_STORE", "")
	t.Setenv("OHMYRASP_POSTGRES_DSN", scratchPostgresDSN(t))
	t.Setenv("OHMYRASP_CLICKHOUSE_DSN", "")
	t.Setenv("OHMYRASP_VALKEY_ADDR", "")
	t.Setenv("OHMYRASP_AUTO_MIGRATE", "true")

	t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD", "")
	if _, _, cleanup, err := buildStore(context.Background(), testLogger()); err == nil {
		cleanup()
		t.Fatal("initializing an empty database without the bootstrap password must fail")
	} else if !errors.Is(err, pgstore.ErrBootstrapPasswordRequired) || !strings.Contains(err.Error(), "OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD") {
		t.Fatalf("expected the sentinel error naming OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD, got %v", err)
	}

	t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD", "main-test-admin-password")
	_, _, cleanup, err := buildStore(context.Background(), testLogger())
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	cleanup()

	t.Setenv("OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD", "")
	_, _, cleanup, err = buildStore(context.Background(), testLogger())
	if err != nil {
		t.Fatalf("an initialized installation must start without the bootstrap password: %v", err)
	}
	cleanup()
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))
}
