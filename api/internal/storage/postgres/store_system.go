package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

func (s *Store) ListSystemSettings(ctx context.Context) ([]control.SystemSetting, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT key, value::text, COALESCE(updated_by, ''), updated_at
		FROM system_settings
		ORDER BY key
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var settings []control.SystemSetting
	for rows.Next() {
		setting, err := scanSystemSetting(rows)
		if err != nil {
			return nil, err
		}
		settings = append(settings, setting)
	}
	return control.FilterSystemSettings(settings), rows.Err()
}

func (s *Store) UpsertSystemSetting(ctx context.Context, actorID string, setting control.SystemSetting) (control.SystemSetting, error) {
	key := normalizeSettingKey(setting.Key)
	if err := control.ValidateSystemSettingKey(key); err != nil {
		return control.SystemSetting{}, err
	}
	if setting.Value == nil {
		return control.SystemSetting{}, fmt.Errorf("%w: setting value is required", control.ErrInvalid)
	}
	body, err := json.Marshal(setting.Value)
	if err != nil {
		return control.SystemSetting{}, err
	}
	updatedAt := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.SystemSetting{}, err
	}
	defer rollback(tx)
	row := tx.QueryRowContext(ctx, `
		INSERT INTO system_settings (key, value, updated_by, updated_at)
		VALUES ($1, $2::jsonb, NULLIF($3, ''), $4)
		ON CONFLICT (key)
		DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
		RETURNING key, value::text, COALESCE(updated_by, ''), updated_at
	`, key, string(body), actorID, updatedAt)
	updated, err := scanSystemSetting(row)
	if err != nil {
		return control.SystemSetting{}, err
	}
	if err := s.audit(ctx, tx, actorID, "system_settings.upsert", key, map[string]any{"key": key}); err != nil {
		return control.SystemSetting{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.SystemSetting{}, err
	}
	return updated, nil
}

func (s *Store) ListApplicationSettings(ctx context.Context, appID string, environmentID string) ([]control.ApplicationSetting, error) {
	appID = strings.TrimSpace(appID)
	environmentID = strings.TrimSpace(environmentID)
	if appID == "" {
		return nil, fmt.Errorf("%w: application id is required", control.ErrInvalid)
	}
	if err := s.validateApplicationSettingScope(ctx, s.db, appID, environmentID); err != nil {
		return nil, err
	}
	settings := make([]control.ApplicationSetting, 0, len(control.MovedApplicationSettingKeys()))
	for _, key := range control.MovedApplicationSettingKeys() {
		setting, err := s.effectiveApplicationSetting(ctx, s.db, appID, environmentID, key)
		if err != nil {
			return nil, err
		}
		settings = append(settings, setting)
	}
	return settings, nil
}

func (s *Store) UpsertApplicationSetting(ctx context.Context, actorID string, setting control.ApplicationSetting) (control.ApplicationSetting, error) {
	setting.ApplicationID = strings.TrimSpace(setting.ApplicationID)
	setting.EnvironmentID = strings.TrimSpace(setting.EnvironmentID)
	setting.Key = normalizeSettingKey(setting.Key)
	if setting.ApplicationID == "" {
		return control.ApplicationSetting{}, fmt.Errorf("%w: application id is required", control.ErrInvalid)
	}
	if !control.IsApplicationScopedSetting(setting.Key) {
		return control.ApplicationSetting{}, fmt.Errorf("%w: setting key is not application-scoped", control.ErrInvalid)
	}
	if setting.Value == nil {
		return control.ApplicationSetting{}, fmt.Errorf("%w: setting value is required", control.ErrInvalid)
	}
	if err := control.ValidateApplicationSettingValue(setting.Key, setting.Value); err != nil {
		return control.ApplicationSetting{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.ApplicationSetting{}, err
	}
	defer rollback(tx)
	if err := s.validateApplicationSettingScope(ctx, tx, setting.ApplicationID, setting.EnvironmentID); err != nil {
		return control.ApplicationSetting{}, err
	}
	if err := s.mergeDecisionModelSecret(ctx, tx, &setting); err != nil {
		return control.ApplicationSetting{}, err
	}
	body, err := json.Marshal(setting.Value)
	if err != nil {
		return control.ApplicationSetting{}, err
	}
	// Exactly one statement runs: a second QueryRowContext on the transaction while the first row is
	// unread leaves two queries in flight on one connection, which fails with "bad connection".
	query := `
		INSERT INTO application_settings (application_id, environment_id, key, value, updated_by, updated_at)
		VALUES ($1, NULLIF($2, ''), $3, $4::jsonb, NULLIF($5, ''), $6)
		ON CONFLICT (application_id, key) WHERE environment_id IS NULL
		DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
		RETURNING application_id, COALESCE(environment_id, ''), key, value::text, COALESCE(updated_by, ''), updated_at
	`
	if setting.EnvironmentID != "" {
		query = `
			INSERT INTO application_settings (application_id, environment_id, key, value, updated_by, updated_at)
			VALUES ($1, $2, $3, $4::jsonb, NULLIF($5, ''), $6)
			ON CONFLICT (application_id, environment_id, key) WHERE environment_id IS NOT NULL
			DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
			RETURNING application_id, COALESCE(environment_id, ''), key, value::text, COALESCE(updated_by, ''), updated_at
		`
	}
	row := tx.QueryRowContext(ctx, query, setting.ApplicationID, setting.EnvironmentID, setting.Key, string(body), actorID, s.now().UTC())
	updated, err := scanApplicationSetting(row)
	if err != nil {
		return control.ApplicationSetting{}, err
	}
	if err := s.audit(ctx, tx, actorID, "application_settings.upsert", updated.ApplicationID, map[string]any{"environment_id": updated.EnvironmentID, "key": updated.Key}); err != nil {
		return control.ApplicationSetting{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.ApplicationSetting{}, err
	}
	return updated, nil
}

func (s *Store) ResolveApplicationConfig(ctx context.Context, appID string, environmentID string) (control.ApplicationConfig, error) {
	appID = strings.TrimSpace(appID)
	environmentID = strings.TrimSpace(environmentID)
	if appID == "" {
		return control.ApplicationConfig{}, fmt.Errorf("%w: application id is required", control.ErrInvalid)
	}
	if err := s.validateApplicationSettingScope(ctx, s.db, appID, environmentID); err != nil {
		return control.ApplicationConfig{}, err
	}
	return s.applicationConfig(ctx, s.db, appID, environmentID)
}

// applicationConfig resolves the settings of a scope that exists, read
// through q so that a caller holding a snapshot gets its configuration. A
// pull calls it with the placement it has just validated, so nothing in it
// can answer an agent with a bare not-found.
func (s *Store) applicationConfig(ctx context.Context, q queryer, appID string, environmentID string) (control.ApplicationConfig, error) {
	settings := map[string]control.ApplicationSetting{}
	for _, key := range control.MovedApplicationSettingKeys() {
		if key == control.SettingKeyDecisionModel {
			if err := s.attachSavedDecisionModel(ctx, q, settings, appID, environmentID); err != nil {
				return control.ApplicationConfig{}, err
			}
			continue
		}
		setting, err := s.effectiveApplicationSetting(ctx, q, appID, environmentID, key)
		if err != nil {
			return control.ApplicationConfig{}, err
		}
		settings[key] = setting
	}
	return control.ApplicationConfigFromSettings(settings), nil
}

func (s *Store) effectiveApplicationSetting(ctx context.Context, q queryer, appID string, environmentID string, key string) (control.ApplicationSetting, error) {
	hardening := normalizeSettingKey(key) == "protection.hardening"
	application, err := s.applicationSettingByScope(ctx, q, appID, "", key)
	appFound := err == nil
	switch {
	case err == nil:
		if hardening {
			application.Value = control.DefaultHardeningMembers(application.Value)
		}
	case errors.Is(err, sql.ErrNoRows):
		application = control.DefaultApplicationSetting(appID, environmentID, key, s.now().UTC())
	default:
		return control.ApplicationSetting{}, err
	}
	if environmentID != "" {
		setting, err := s.applicationSettingByScope(ctx, q, appID, environmentID, key)
		if err == nil {
			if hardening {
				setting.Value, setting.Inherited = control.InheritHardeningMembers(setting.Value, application.Value)
			}
			control.MarkDecisionModelInheritance(&setting, environmentID, appFound, true)
			return setting, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return control.ApplicationSetting{}, err
		}
		if hardening {
			application.Inherited = control.InheritableHardeningMembers()
		}
	}
	control.MarkDecisionModelInheritance(&application, environmentID, appFound, false)
	return application, nil
}

func (s *Store) MaintenanceCleanup(ctx context.Context, actorID string, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupReport, error) {
	request, err := control.NormalizeMaintenanceCleanupRequest(request)
	if err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	if request.ApplicationID != "" {
		exists, err := rowExists(ctx, s.db, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`, request.ApplicationID, s.organizationID)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		if !exists {
			return control.MaintenanceCleanupReport{}, control.ErrNotFound
		}
	}
	report := emptyMaintenanceCleanupReport(request)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	defer rollback(tx)
	// Events go before deliveries, the order a purge takes them in (see
	// markEventsPurged); the deliveries are counted first, so one selected
	// here counts whether its event's purge or the delete below removed it.
	if request.IncludeAlertDeliveries {
		count, err := s.countCleanupRows(ctx, tx, "alert_deliveries", "created_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["alert_deliveries"] = count
	}
	if request.IncludeEvents {
		count, err := s.cleanupEvents(ctx, tx, request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["events"] = count
	}
	if request.IncludeAlertDeliveries && !request.DryRun {
		if err := s.deleteCleanupRows(ctx, tx, "alert_deliveries", "created_at", request); err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
	}
	if request.IncludeDependencies {
		count, err := s.countCleanupRows(ctx, tx, "application_dependencies", "last_observed_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["dependencies"] = count
		if !request.DryRun {
			if err := s.deleteCleanupRows(ctx, tx, "application_dependencies", "last_observed_at", request); err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
		}
	}
	if request.IncludeBaselineFindings {
		count, err := s.countCleanupRows(ctx, tx, "baseline_findings", "observed_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["baseline_findings"] = count
		if !request.DryRun {
			if err := s.deleteCleanupRows(ctx, tx, "baseline_findings", "observed_at", request); err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	if analytics, ok := s.analytics.(MaintenanceAnalytics); ok {
		analyticsReport, err := analytics.CleanupOperationalData(ctx, request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		for key, count := range analyticsReport.Counts {
			report.Counts[key] = count
		}
	}
	if !request.DryRun {
		if err := s.audit(ctx, s.db, actorID, "maintenance.cleanup", "operational-data", map[string]any{
			"application_id": request.ApplicationID,
			"before":         request.Before.Format(time.RFC3339),
			"counts":         report.Counts,
		}); err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
	}
	return report, nil
}

func (s *Store) ListAuditLogs(ctx context.Context) ([]control.AuditLog, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, COALESCE(actor_id, ''), action, resource, details::text, created_at
		FROM audit_logs
		ORDER BY created_at DESC
		LIMIT 500
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []control.AuditLog
	for rows.Next() {
		var log control.AuditLog
		var details string
		if err := rows.Scan(&log.ID, &log.ActorID, &log.Action, &log.Resource, &details, &log.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(details), &log.Details); err != nil {
			return nil, err
		}
		logs = append(logs, log)
	}
	return logs, rows.Err()
}

func (s *Store) RecordAuditLog(ctx context.Context, actorID string, action string, resource string, details map[string]any) error {
	return s.audit(ctx, s.db, actorID, action, resource, details)
}

func emptyMaintenanceCleanupReport(request control.MaintenanceCleanupRequest) control.MaintenanceCleanupReport {
	return control.MaintenanceCleanupReport{
		ApplicationID: request.ApplicationID,
		Before:        request.Before,
		DryRun:        request.DryRun,
		Counts: map[string]int{
			"events":                   0,
			"dependencies":             0,
			"baseline_findings":        0,
			"alert_deliveries":         0,
			"clickhouse_events":        0,
			"clickhouse_event_details": 0,
			"clickhouse_dependencies":  0,
			"clickhouse_rollups":       0,
		},
	}
}

func (s *Store) countCleanupRows(ctx context.Context, q queryer, table string, timeColumn string, request control.MaintenanceCleanupRequest) (int, error) {
	where, args := cleanupWhere(table, timeColumn, request)
	var count int
	if err := q.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s AS t %s`, table, where), args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) deleteCleanupRows(ctx context.Context, q queryer, table string, timeColumn string, request control.MaintenanceCleanupRequest) error {
	where, args := cleanupWhere(table, timeColumn, request)
	_, err := q.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s AS t %s`, table, where), args...)
	return err
}

// owesNoRetraction keeps an event whose purge still owes analytics a
// retraction: its row keeps the id from being accepted again meanwhile.
const owesNoRetraction = `NOT EXISTS (SELECT 1 FROM event_retractions r WHERE r.event_id = t.id)`

const cleanupEventChunk = 1000

// cleanupEvents takes the events cleanup selects out of the store the way a
// purge does, and returns how many it took (a dry run counts them). An event
// not purged yet is purged in place: it leaves every view and owes analytics
// the retraction of its generation, in this transaction. A purged row goes
// once it owes nothing, which for an event purged here is a later run after
// the outbox worker retracted it. Analytics loses rows only through those
// retractions, never by date, so a newer generation of the same event or a
// tombstone that still guards a late delivery is never reached.
//
// It locks the candidates in id order, as event batches do, and decides in
// later statements. Under READ COMMITTED a single statement that waited for a
// purge's row lock would judge the retraction the purge just committed by its
// own earlier snapshot.
func (s *Store) cleanupEvents(ctx context.Context, tx *sql.Tx, request control.MaintenanceCleanupRequest) (int, error) {
	where, args := cleanupWhere("event_ingest_outbox", "occurred_at", request)
	if request.DryRun {
		var count int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_ingest_outbox AS t `+where+` AND t.purged_at IS NULL`, args...).Scan(&count)
		return count, err
	}
	lock := fmt.Sprintf(`SELECT t.id FROM event_ingest_outbox AS t %s AND t.id COLLATE "C" > $%d ORDER BY t.id COLLATE "C" LIMIT %d FOR UPDATE`, where, len(args)+1, cleanupEventChunk)
	now := s.now().UTC()
	taken, after := 0, ""
	for {
		ids, err := queryStrings(ctx, tx, lock, append(args, after)...)
		if err != nil || len(ids) == 0 {
			return taken, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM event_ingest_outbox AS t WHERE t.id = ANY($1::text[]) AND t.purged_at IS NOT NULL AND `+owesNoRetraction, ids); err != nil {
			return taken, err
		}
		purged, _, err := s.markEventsPurged(ctx, tx, ids, now, false)
		if err != nil {
			return taken, err
		}
		taken += len(purged)
		if len(ids) < cleanupEventChunk {
			return taken, nil
		}
		after = ids[len(ids)-1]
	}
}

func cleanupWhere(table string, timeColumn string, request control.MaintenanceCleanupRequest) (string, []any) {
	args := []any{request.Before}
	where := fmt.Sprintf(`WHERE t.%s < $1`, timeColumn)
	if request.ApplicationID == "" {
		return where, args
	}
	args = append(args, request.ApplicationID)
	if table == "alert_deliveries" {
		where += ` AND EXISTS (
			SELECT 1 FROM event_ingest_outbox AS e
			WHERE e.id = t.event_id AND e.application_id = $2
		)`
		return where, args
	}
	where += ` AND t.application_id = $2`
	return where, args
}

func scanSystemSetting(row interface {
	Scan(...any) error
}) (control.SystemSetting, error) {
	var setting control.SystemSetting
	var valueJSON string
	if err := row.Scan(&setting.Key, &valueJSON, &setting.UpdatedBy, &setting.UpdatedAt); err != nil {
		return control.SystemSetting{}, err
	}
	if err := json.Unmarshal([]byte(valueJSON), &setting.Value); err != nil {
		return control.SystemSetting{}, err
	}
	return setting, nil
}

func scanApplicationSetting(row interface {
	Scan(...any) error
}) (control.ApplicationSetting, error) {
	var setting control.ApplicationSetting
	var valueJSON string
	if err := row.Scan(&setting.ApplicationID, &setting.EnvironmentID, &setting.Key, &valueJSON, &setting.UpdatedBy, &setting.UpdatedAt); err != nil {
		return control.ApplicationSetting{}, err
	}
	if err := json.Unmarshal([]byte(valueJSON), &setting.Value); err != nil {
		return control.ApplicationSetting{}, err
	}
	return setting, nil
}

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
