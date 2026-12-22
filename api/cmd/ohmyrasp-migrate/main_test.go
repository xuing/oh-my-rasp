package main

import (
	"database/sql"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
	"github.com/ohmyrasp/control-plane/internal/storage/postgrestest"
)

// asMigrator makes the test binary run as ohmyrasp-migrate itself, so a test
// sees what an operator does: the flags, the output and the exit status.
const asMigrator = "OHMYRASP_TEST_AS_MIGRATOR"

const connectLimit = 2 * time.Second

func TestMain(m *testing.M) {
	if os.Getenv(asMigrator) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

func migrate(t *testing.T, args ...string) (output string, err error) {
	t.Helper()
	command := exec.CommandContext(t.Context(), os.Args[0], args...)
	command.Env = append(os.Environ(), asMigrator+"=1")
	out, err := command.CombinedOutput()
	return string(out), err
}

// -timeout is how long the migrator waits for a database to answer. It never
// ends an upgrade: one cut off part way would be cut off at the same place
// each time it ran again, and leave an installation no version runs on.
func TestAnUpgradeThatOutlastsTheTimeoutFinishes(t *testing.T) {
	dsn := postgrestest.SlowUpgrade(t, connectLimit)
	if output, err := migrate(t, "-postgres-dsn", dsn, "-skip-clickhouse", "-timeout", connectLimit.String()); err != nil {
		t.Fatalf("the upgrade: %v\n%s", err, output)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrations.Verify(t.Context(), migrations.Stores{Postgres: db}); err != nil {
		t.Fatalf("the API would not start on the upgraded installation: %v", err)
	}
}
