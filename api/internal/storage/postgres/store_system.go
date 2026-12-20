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

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
