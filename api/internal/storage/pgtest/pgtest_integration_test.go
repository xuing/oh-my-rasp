package pgtest

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const testLockID = 0x6f686d7970677465

func TestEnsureCitextFailsWhenTheExtensionLivesOutsidePublic(t *testing.T) {
	dsn := os.Getenv("OHMYRASP_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Skip("set OHMYRASP_POSTGRES_TEST_DSN to run postgres integration tests")
	}
	ctx := t.Context()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	// A scratch database of its own: moving citext would break the shared one.
	name := "pgtest_citext_" + time.Now().Format("150405.000000000")
	name = strings.ReplaceAll(name, ".", "_")
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatalf("create scratch database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), `DROP DATABASE `+name+` WITH (FORCE)`)
	})
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	parsed.Path = "/" + name
	scratch, err := sql.Open("pgx", parsed.String())
	if err != nil {
		t.Fatalf("open scratch database: %v", err)
	}
	t.Cleanup(func() { _ = scratch.Close() })

	if err := EnsureCitext(ctx, scratch, testLockID); err != nil {
		t.Fatalf("install into an empty database: %v", err)
	}
	if err := EnsureCitext(ctx, scratch, testLockID); err != nil {
		t.Fatalf("a second call must be a no-op: %v", err)
	}
	if _, err := scratch.ExecContext(ctx, `DROP EXTENSION citext CASCADE; CREATE SCHEMA stray; CREATE EXTENSION citext SCHEMA stray`); err != nil {
		t.Fatalf("move citext to another schema: %v", err)
	}
	err = EnsureCitext(ctx, scratch, testLockID)
	if err == nil {
		t.Fatal("citext in another schema must be reported")
	}
	for _, want := range []string{`"stray"`, "DROP EXTENSION citext CASCADE"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %s", err, want)
		}
	}
}
