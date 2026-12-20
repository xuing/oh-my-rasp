package postgres

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// API replicas of the release before the settings conversion may still be
// running while it does. These tests pause such a replica's writes at the
// points that matter, on sessions whose transactions default to REPEATABLE
// READ, which the runner must not inherit: a conversion that waited for a
// replica has to copy what the replica committed meanwhile.
const repeatableReadSession = "&default_transaction_isolation=repeatable%20read"

// migrator opens a connection to the legacy schema of its own and returns it
// with its backend pid; the runner then migrates on that same connection.
func (l *legacySettings) migrator() (*sql.DB, int) {
	l.t.Helper()
	db, err := sql.Open("pgx", l.dsn)
	if err != nil {
		l.t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	l.t.Cleanup(func() { _ = db.Close() })
	var pid int
	if err := db.QueryRowContext(l.t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		l.t.Fatal(err)
	}
	return db, pid
}

func backendPID(t *testing.T, tx *sql.Tx) int {
	t.Helper()
	var pid int
	if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// An old replica creates an application with two inserts: the application,
// then its settings. The conversion starts between them. It needs locks on
// applications for the new table's foreign keys, which wait for the replica;
// the replica then needs the legacy table, which the conversion must not hold
// yet, or each waits for the other and Postgres aborts one of them. Once the
// replica commits, the conversion copies its settings.
func TestSettingsConversionDoesNotDeadlockWithAnApplicationBeingCreated(t *testing.T) {
	legacy := newLegacySettings(t, repeatableReadSession)
	ctx := t.Context()
	replica, err := legacy.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replica.Rollback() })
	replicaPID := backendPID(t, replica)
	if _, err := replica.ExecContext(ctx, `INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_old', $1, 'old', 'x', 'x')`, defaultOrganizationID); err != nil {
		t.Fatal(err)
	}

	migratorDB, migratorPID := legacy.migrator()
	converted := make(chan error, 1)
	go func() { converted <- migrations.ApplyPostgresUpTo(ctx, migratorDB, settingsConversionVersion(t)) }()
	waitUntilBlocked(t, legacy.db, migratorPID, replicaPID, nil)

	if _, err := replica.ExecContext(ctx, `
		INSERT INTO application_settings (application_id, key, value)
		VALUES ('app_old', 'protection.hardening', '{"mode":"enforce","block_reflection_abuse":true,"block_process_execution":true,"outside_request":"block"}')
	`); err != nil {
		t.Fatalf("the replica's second insert: %v", err)
	}
	if err := replica.Commit(); err != nil {
		t.Fatalf("the replica's commit: %v", err)
	}
	if err := <-converted; err != nil {
		t.Fatalf("the conversion: %v", err)
	}
	if mode := legacy.scalar(`SELECT hardening_mode FROM protection_settings WHERE application_id = 'app_old'`); mode != "enforce" {
		t.Fatalf("expected the replica's committed settings to be converted, got hardening_mode %q", mode)
	}
}

// An old replica saving a setting checks the scope with plain reads of
// applications and environments, then locks the setting's row and upserts it
// (aad5950f:storage/postgres/store_system.go UpsertApplicationSetting). Paused
// right after the check, it holds nothing the conversion waits for: the
// conversion completes, and the replica's write then fails with a message to
// upgrade instead of landing in a table nothing reads.
func TestSettingsConversionRefusesAnOldReplicasWritePausedAfterItsScopeCheck(t *testing.T) {
	legacy := newLegacySettings(t, repeatableReadSession)
	ctx := t.Context()
	legacy.addApplication("app_old", "env_old")
	legacy.addRow("app_old", "", "protection.hardening", json.RawMessage(`{"mode":"enforce"}`))

	replica, err := legacy.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replica.Rollback() })
	var found int
	if err := replica.QueryRowContext(ctx, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, "app_old", defaultOrganizationID).Scan(&found); err != nil {
		t.Fatal(err)
	}
	if err := replica.QueryRowContext(ctx, `SELECT 1 FROM environments WHERE id = $1 AND application_id = $2`, "env_old", "app_old").Scan(&found); err != nil {
		t.Fatal(err)
	}

	migratorDB, _ := legacy.migrator()
	converted := make(chan error, 1)
	go func() { converted <- migrations.ApplyPostgresUpTo(ctx, migratorDB, settingsConversionVersion(t)) }()
	select {
	case err := <-converted:
		if err != nil {
			t.Fatalf("the conversion: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the conversion waited for a replica that had only checked the scope")
	}

	var existing string
	if err := replica.QueryRowContext(ctx, `
		SELECT value::text FROM application_settings
		WHERE application_id = $1 AND environment_id = $2 AND key = $3 FOR UPDATE`,
		"app_old", "env_old", "protection.decision_model").Scan(&existing); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("the replica's row lock: %v", err)
	}
	_, err = replica.ExecContext(ctx, `
		INSERT INTO application_settings (application_id, environment_id, key, value, updated_by, updated_at)
		VALUES ($1, $2, $3, '{"enabled":false}'::jsonb, NULL, now())
		ON CONFLICT (application_id, environment_id, key) WHERE environment_id IS NOT NULL
		DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
		"app_old", "env_old", "protection.decision_model")
	assertLegacySettingsRefused(t, err)
	_ = replica.Rollback()

	if rows := legacy.scalar(`SELECT count(*)::text FROM application_settings WHERE environment_id = 'env_old'`); rows != "0" {
		t.Errorf("the replica's write landed in the legacy table: %s rows", rows)
	}
	if mode := legacy.scalar(`SELECT hardening_mode FROM protection_settings WHERE application_id = 'app_old' AND environment_id IS NULL`); mode != "enforce" {
		t.Errorf("the settings saved before the conversion were not converted: hardening_mode %q", mode)
	}
}

// After the conversion every write to the legacy table fails, whatever the
// statement, except the ones a foreign key makes: deleting an application, an
// environment or a user still works, and takes the legacy rows that point at
// it along as before.
func TestTheLegacySettingsTableRefusesWritesButNotForeignKeyActions(t *testing.T) {
	legacy := newLegacySettings(t, "")
	legacy.addApplication("app_kept", "env_gone")
	legacy.addApplication("app_gone", "env_of_gone")
	legacy.addRow("app_kept", "", "protection.hardening", json.RawMessage(`{"mode":"enforce"}`))
	legacy.addRow("app_kept", "env_gone", "protection.hardening", json.RawMessage(`{"mode":"monitor"}`))
	legacy.addRow("app_gone", "", "protection.allowlist", json.RawMessage(`{"enabled":true,"entries":["/a"]}`))
	legacy.convert()

	for _, statement := range []string{
		`INSERT INTO application_settings (application_id, key, value) VALUES ('app_kept', 'protection.allowlist', '{}')`,
		`UPDATE application_settings SET value = '{}'`,
		`DELETE FROM application_settings`,
		`TRUNCATE application_settings`,
	} {
		_, err := legacy.db.ExecContext(t.Context(), statement)
		assertLegacySettingsRefused(t, err)
	}

	legacy.exec(`DELETE FROM users WHERE id = 'usr_upgrade'`)
	legacy.exec(`DELETE FROM environments WHERE id = 'env_gone'`)
	legacy.exec(`DELETE FROM applications WHERE id = 'app_gone'`)
	if left := legacy.scalar(`SELECT string_agg(application_id || '/' || coalesce(environment_id, '-') || '/' || coalesce(updated_by, 'nobody'), ',') FROM application_settings`); left != "app_kept/-/nobody" {
		t.Errorf("legacy rows after the deletes: %s", left)
	}
}

func assertLegacySettingsRefused(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("expected the legacy table to refuse the write, got %v", err)
	}
	if pgErr.Code != "25006" || !strings.Contains(pgErr.Message, "moved to protection_settings") || !strings.Contains(pgErr.Hint, "upgrade it") {
		t.Errorf("the refusal is %s %q (hint %q): expected read_only_sql_transaction saying the settings moved and the instance must be upgraded", pgErr.Code, pgErr.Message, pgErr.Hint)
	}
}
