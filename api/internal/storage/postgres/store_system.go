package postgres

import (
	"context"
	"encoding/json"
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
	if request.IncludeAlertDeliveries {
		count, err := s.countCleanupRows(ctx, tx, "alert_deliveries", "created_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["alert_deliveries"] = count
		if !request.DryRun {
			if err := s.deleteCleanupRows(ctx, tx, "alert_deliveries", "created_at", request); err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
		}
	}
	if request.IncludeEvents {
		count, err := s.countCleanupRows(ctx, tx, "event_ingest_outbox", "occurred_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["events"] = count
		if !request.DryRun {
			if err := s.deleteCleanupRows(ctx, tx, "event_ingest_outbox", "occurred_at", request); err != nil {
				return control.MaintenanceCleanupReport{}, err
			}
		}
	}
	if request.IncludeDependencies {
		count, err := s.countCleanupRows(ctx, tx, "dependency_inventory", "last_observed_at", request)
		if err != nil {
			return control.MaintenanceCleanupReport{}, err
		}
		report.Counts["dependencies"] = count
		if !request.DryRun {
			if err := s.deleteCleanupRows(ctx, tx, "dependency_inventory", "last_observed_at", request); err != nil {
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

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
