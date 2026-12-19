// Package legacysettings is migration 040's Go step: it converts the
// application_settings rows of releases v0.2.0-alpha.1 through v0.4.0 to
// protection_settings.
//
// A row some release could have stored (the input domain, documented in
// domain.go) converts to the fields that make every agent read what it read
// before. Any other row was edited by hand: it is left out and audited as
// settings.migration_skipped, and Preview lists those rows before an upgrade.
// Decision models are judged and read with release v0.4.0's own code, frozen
// in package v040.
package legacysettings

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings/v040"
)

// Convert runs inside migration 040's transaction, after its SQL has created
// protection_settings and locked application_settings against writes. It
// copies the legacy rows, removes the credentials older builds kept in them
// and in system_settings, and then seals application_settings: the table
// stays, so that API replicas of an older release still serving agents during
// the upgrade read what they read before, but any write to it fails with a
// message to upgrade, instead of landing where nothing reads it. A later
// migration drops it.
func Convert(ctx context.Context, tx *sql.Tx) error {
	rows, err := readLegacyRows(ctx, tx)
	if err != nil {
		return err
	}
	planned, err := planConversion(rows)
	if err != nil {
		return err
	}
	for _, settings := range planned.settings {
		if err := insertProtectionSettings(ctx, tx, settings); err != nil {
			return err
		}
	}
	for _, skipped := range planned.skipped {
		if err := audit(ctx, tx, skipped.ApplicationID, skipped); err != nil {
			return err
		}
	}
	for _, s := range planned.scrubbed {
		if _, err := tx.ExecContext(ctx, `
			UPDATE application_settings SET value = $4::jsonb
			WHERE application_id = $1 AND environment_id IS NOT DISTINCT FROM NULLIF($2, '') AND key = $3`,
			s.row.applicationID, s.row.environmentID, s.row.key, s.value); err != nil {
			return fmt.Errorf("remove credentials from a legacy decision model: %w", err)
		}
	}
	reserved, err := reservedSystemSettings(ctx, tx)
	if err != nil {
		return err
	}
	for _, skipped := range reserved {
		if _, err := tx.ExecContext(ctx, `DELETE FROM system_settings WHERE key = $1`, skipped.Setting); err != nil {
			return fmt.Errorf("remove a reserved system setting: %w", err)
		}
		if err := audit(ctx, tx, skipped.Setting, skipped); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, sealLegacySettings); err != nil {
		return fmt.Errorf("seal application_settings: %w", err)
	}
	return nil
}

// Preview lists the rows Convert would leave out of the settings in db, and
// changes nothing. Operators run it before an upgrade
// (ohmyrasp-migrate -preview-settings).
func Preview(ctx context.Context, db *sql.DB) ([]Skip, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := readLegacyRows(ctx, tx)
	if err != nil {
		return nil, err
	}
	planned, err := planConversion(rows)
	if err != nil {
		return nil, err
	}
	reserved, err := reservedSystemSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	return append(planned.skipped, reserved...), nil
}

// sealLegacySettings makes every write to application_settings fail, except
// the ones a foreign key makes when an application, an environment or a user
// is deleted (those run inside the key's trigger, one level down).
const sealLegacySettings = `
CREATE FUNCTION refuse_legacy_application_settings_write() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF pg_trigger_depth() > 1 THEN
		RETURN NULL;
	END IF;
	RAISE EXCEPTION 'application_settings is read-only: protection settings moved to protection_settings in migration 040'
		USING ERRCODE = 'read_only_sql_transaction',
			HINT = 'This API instance runs a release older than its database; upgrade it.';
END
$$;

CREATE TRIGGER application_settings_moved
	BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON application_settings
	FOR EACH STATEMENT EXECUTE FUNCTION refuse_legacy_application_settings_write();
`

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func readLegacyRows(ctx context.Context, q queryer) ([]legacyRow, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT s.application_id, coalesce(s.environment_id, ''), s.key, s.value::text,
			coalesce(s.updated_by, ''), coalesce(u.email, ''), s.updated_at,
			s.environment_id IS NOT NULL AND e.application_id IS DISTINCT FROM s.application_id
		FROM application_settings s
		LEFT JOIN environments e ON e.id = s.environment_id
		LEFT JOIN users u ON u.id = s.updated_by
		ORDER BY s.application_id, s.environment_id NULLS FIRST, s.key`)
	if err != nil {
		return nil, fmt.Errorf("read application_settings: %w", err)
	}
	defer rows.Close()
	var out []legacyRow
	for rows.Next() {
		var row legacyRow
		if err := rows.Scan(&row.applicationID, &row.environmentID, &row.key, &row.value, &row.updatedBy, &row.email, &row.updatedAt, &row.foreign); err != nil {
			return nil, fmt.Errorf("read application_settings: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// reservedSystemSettings are the system_settings rows under a key that is
// application-scoped. Migration 033 moved four of them and left
// protection.decision_model, which no release read again (v0.4.0 hid such rows
// from every read, FilterSystemSettings, matching keys as this does).
func reservedSystemSettings(ctx context.Context, q queryer) ([]Skip, error) {
	rows, err := q.QueryContext(ctx, `SELECT key FROM system_settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("read system_settings: %w", err)
	}
	defer rows.Close()
	var out []Skip
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, fmt.Errorf("read system_settings: %w", err)
		}
		if v040.IsApplicationScopedSetting(key) {
			out = append(out, Skip{Scope: "system", Setting: key, Reason: "application-scoped, and no release read it from system settings"})
		}
	}
	return out, rows.Err()
}

func insertProtectionSettings(ctx context.Context, tx *sql.Tx, s protectionSettings) error {
	var entries, model sql.NullString
	if s.allowlistEntries != nil {
		entries = sql.NullString{String: jsonText(*s.allowlistEntries), Valid: true}
	}
	if s.decisionModel != nil {
		model = sql.NullString{String: jsonText(*s.decisionModel), Valid: true}
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO protection_settings (application_id, environment_id, hardening_mode, block_reflection_abuse,
			block_process_execution, outside_request, allowlist_enabled, allowlist_entries, decision_model, revision,
			updated_by, updated_by_email, updated_at)
		VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, 1, NULLIF($10, ''), NULLIF($11, ''), $12)`,
		s.applicationID, s.environmentID, s.hardeningMode, s.blockReflectionAbuse, s.blockProcessExecution, s.outsideRequest,
		s.allowlistEnabled, entries, model, s.updatedBy, s.updatedByEmail, s.updatedAt)
	if err != nil {
		return fmt.Errorf("write protection_settings: %w", err)
	}
	return nil
}

// audit records a row the conversion left out. The actor is the migration,
// which has none.
func audit(ctx context.Context, tx *sql.Tx, resource string, skipped Skip) error {
	details, err := json.Marshal(map[string]string{
		"scope": skipped.Scope, "environment_id": skipped.EnvironmentID, "setting": skipped.Setting, "reason": skipped.Reason,
	})
	if err != nil {
		return err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at)
		VALUES ($1, NULL, 'settings.migration_skipped', $2, $3::jsonb, $4)`,
		"aud_"+hex.EncodeToString(id[:]), resource, string(details), time.Now().UTC()); err != nil {
		return fmt.Errorf("audit a skipped legacy setting: %w", err)
	}
	return nil
}
