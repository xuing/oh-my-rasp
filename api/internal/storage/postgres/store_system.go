package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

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
	// purgeEvents); the deliveries are counted first, so one selected here
	// counts whether its event's deletion or the delete below removed it.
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

func emptyMaintenanceCleanupReport(request control.MaintenanceCleanupRequest) control.MaintenanceCleanupReport {
	return control.MaintenanceCleanupReport{
		ApplicationID: request.ApplicationID,
		Before:        request.Before,
		DryRun:        request.DryRun,
		Counts: map[string]int{
			"events":                  0,
			"dependencies":            0,
			"baseline_findings":       0,
			"alert_deliveries":        0,
			"clickhouse_dependencies": 0,
			"clickhouse_rollups":      0,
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

const cleanupEventChunk = 1000

// cleanupEvents deletes the events cleanup selects, with the alert deliveries
// they fired, and bumps their months so analytics drops them on the next
// rebuild; it returns how many it deleted (a dry run counts them). It locks
// the candidates in id order, as event batches do, a chunk at a time.
func (s *Store) cleanupEvents(ctx context.Context, tx *sql.Tx, request control.MaintenanceCleanupRequest) (int, error) {
	where, args := cleanupWhere("event_ingest_outbox", "occurred_at", request)
	if request.DryRun {
		var count int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_ingest_outbox AS t `+where, args...).Scan(&count)
		return count, err
	}
	lock := fmt.Sprintf(`SELECT t.id FROM event_ingest_outbox AS t %s AND t.id COLLATE "C" > $%d ORDER BY t.id COLLATE "C" LIMIT %d FOR UPDATE`, where, len(args)+1, cleanupEventChunk)
	deleted, after := 0, ""
	for {
		ids, err := queryStrings(ctx, tx, lock, append(args, after)...)
		if err != nil || len(ids) == 0 {
			return deleted, err
		}
		times, err := deleteEvents(ctx, tx, ids)
		if err != nil {
			return deleted, err
		}
		if err := touchEventMonths(ctx, tx, times); err != nil {
			return deleted, err
		}
		deleted += len(times)
		if len(ids) < cleanupEventChunk {
			return deleted, nil
		}
		after = ids[len(ids)-1]
	}
}

// deleteEvents deletes the events ids name, whose locks the caller holds, and
// returns when each occurred. Their alert deliveries go with them.
func deleteEvents(ctx context.Context, tx *sql.Tx, ids []string) ([]control.EventTime, error) {
	rows, err := tx.QueryContext(ctx, `DELETE FROM event_ingest_outbox WHERE id = ANY($1::text[]) RETURNING occurred_at`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var times []control.EventTime
	for rows.Next() {
		var at control.EventTime
		if err := rows.Scan(&at); err != nil {
			return nil, err
		}
		times = append(times, at)
	}
	return times, rows.Err()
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

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
