package postgres

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations"
)

// settingsConversion splits the migrations at the one that converts
// application_settings: those before it, and it.
func settingsConversion(t *testing.T) (before []migrations.Migration, conversion migrations.Migration) {
	t.Helper()
	all, err := migrations.List(migrations.Postgres)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(all, func(m migrations.Migration) bool {
		return strings.HasSuffix(m.Name, "_convert_application_settings_to_protection_settings.sql")
	})
	if at < 0 {
		t.Fatal("no migration converts application_settings")
	}
	return all[:at], all[at]
}

// applyEach runs migrations as the runner does, one transaction each.
func applyEach(t *testing.T, db *sql.DB, list ...migrations.Migration) {
	t.Helper()
	for _, migration := range list {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(t.Context(), migration.SQL); err != nil {
			t.Fatalf("apply %s: %v", migration.Name, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

// An old API replica creates an application with two inserts: the
// application, then its settings. The conversion starts between them. It
// needs locks on applications for the new table's foreign keys, which wait
// for the replica; the replica then needs the legacy table, which the
// conversion must not hold yet, or each waits for the other and Postgres
// aborts one of them.
func TestSettingsConversionDoesNotDeadlockWithAnApplicationBeingCreated(t *testing.T) {
	dsn := emptyScratchSchema(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	before, conversion := settingsConversion(t)
	applyEach(t, db, before...)
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id, name) VALUES ($1, 'Upgrade')`, defaultOrganizationID); err != nil {
		t.Fatal(err)
	}

	replica, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replica.Rollback() })
	var replicaPID int
	if err := replica.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&replicaPID); err != nil {
		t.Fatal(err)
	}
	if _, err := replica.ExecContext(ctx, `INSERT INTO applications (id, organization_id, name, secret_hash, secret_preview) VALUES ('app_old', $1, 'old', 'x', 'x')`, defaultOrganizationID); err != nil {
		t.Fatal(err)
	}

	migrator, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = migrator.Close() })
	var migratorPID int
	if err := migrator.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&migratorPID); err != nil {
		t.Fatal(err)
	}
	converted := make(chan error, 1)
	go func() { converted <- convertInTransaction(ctx, migrator, conversion) }()
	waitUntilBlocked(t, db, migratorPID, replicaPID)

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

	var mode string
	if err := db.QueryRowContext(ctx, `SELECT hardening_mode FROM protection_settings WHERE application_id = 'app_old'`).Scan(&mode); err != nil || mode != "enforce" {
		t.Fatalf("expected the replica's committed settings to be converted, got %q %v", mode, err)
	}
}

func convertInTransaction(ctx context.Context, conn *sql.Conn, conversion migrations.Migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, conversion.SQL); err != nil {
		return err
	}
	return tx.Commit()
}
