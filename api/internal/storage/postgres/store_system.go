package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// MaintenanceCleanup takes the data a cleanup selects out of the store and
// audits it, in one console transaction. A dry run counts the same rows in
// one snapshot and writes nothing.
func (s *Store) MaintenanceCleanup(ctx context.Context, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupReport, error) {
	request, err := control.NormalizeMaintenanceCleanupRequest(request)
	if err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	report := control.MaintenanceCleanupReport{ApplicationID: request.ApplicationID, Before: request.Before, DryRun: request.DryRun}
	if request.DryRun {
		report.Counts, err = within(ctx, s, read, func(ctx context.Context, tx *sql.Tx) (control.MaintenanceCleanupCounts, error) {
			return countCleanup(ctx, tx, request)
		})
		return report, err
	}
	err = s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		if report.Counts, err = countCleanup(ctx, tx, request); err != nil {
			return err
		}
		if request.IncludeEvents {
			// An event's deliveries go with it (ON DELETE CASCADE).
			where, args := cleanupWhere("t", "event_ingest_outbox", "occurred_at", request)
			if _, err := tx.ExecContext(ctx, `DELETE FROM event_ingest_outbox AS t `+where, args...); err != nil {
				return err
			}
		}
		for _, class := range cleanupClasses {
			if class.included(request) {
				where, args := cleanupWhere("t", class.table, class.age, request)
				if _, err := tx.ExecContext(ctx, `DELETE FROM `+class.table+` AS t `+where, args...); err != nil {
					return err
				}
			}
		}
		return s.audit(ctx, tx, control.AuditMaintenanceCleanup, "operational-data", map[string]any{
			"application_id": request.ApplicationID,
			"before":         request.Before.Format(time.RFC3339Nano),
			"counts":         report.Counts,
		})
	})
	if err != nil {
		return control.MaintenanceCleanupReport{}, err
	}
	return report, nil
}

// cleanupClasses are the classes a cleanup takes by their own age, besides
// events: table holds them, age is the column that dates them and count is
// where the report counts them.
var cleanupClasses = []struct {
	table, age string
	included   func(control.MaintenanceCleanupRequest) bool
	count      func(*control.MaintenanceCleanupCounts) *int
}{
	{"rule_overhead_rollups", "bucket_start",
		func(r control.MaintenanceCleanupRequest) bool { return r.IncludeEvents },
		func(c *control.MaintenanceCleanupCounts) *int { return &c.RuleOverhead }},
	{"alert_deliveries", "created_at",
		func(r control.MaintenanceCleanupRequest) bool { return r.IncludeAlertDeliveries },
		func(c *control.MaintenanceCleanupCounts) *int { return &c.AlertDeliveries }},
	{"application_dependencies", "last_observed_at",
		func(r control.MaintenanceCleanupRequest) bool { return r.IncludeDependencies },
		func(c *control.MaintenanceCleanupCounts) *int { return &c.Dependencies }},
	{"baseline_findings", "observed_at",
		func(r control.MaintenanceCleanupRequest) bool { return r.IncludeBaselineFindings },
		func(c *control.MaintenanceCleanupCounts) *int { return &c.BaselineFindings }},
}

// countCleanup counts the rows the cleanup takes, each once: a delivery of
// an event the cleanup takes is cascaded, whatever its age.
func countCleanup(ctx context.Context, tx *sql.Tx, request control.MaintenanceCleanupRequest) (control.MaintenanceCleanupCounts, error) {
	var counts control.MaintenanceCleanupCounts
	events, args := cleanupWhere("e", "event_ingest_outbox", "occurred_at", request)
	if request.IncludeEvents {
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*), COALESCE(SUM((SELECT COUNT(*) FROM alert_deliveries AS d WHERE d.event_id = e.id)), 0)
			FROM event_ingest_outbox AS e `+events, args...).Scan(&counts.Events, &counts.CascadedAlertDeliveries); err != nil {
			return counts, err
		}
	}
	for _, class := range cleanupClasses {
		if !class.included(request) {
			continue
		}
		where, _ := cleanupWhere("t", class.table, class.age, request)
		if class.table == "alert_deliveries" && request.IncludeEvents {
			where += ` AND NOT EXISTS (SELECT 1 FROM event_ingest_outbox AS e ` + events + ` AND e.id = t.event_id)`
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+class.table+` AS t `+where, args...).Scan(class.count(&counts)); err != nil {
			return counts, err
		}
	}
	return counts, nil
}

// cleanupWhere selects, from table as alias, the rows from before the
// cutoff by their age column, of the request's application when it names
// one. Its arguments are the cutoff and the application, in that order,
// whatever the table.
func cleanupWhere(alias string, table string, age string, request control.MaintenanceCleanupRequest) (string, []any) {
	args := []any{request.Before}
	where := fmt.Sprintf(`WHERE %s.%s < $1`, alias, age)
	if request.ApplicationID == "" {
		return where, args
	}
	args = append(args, request.ApplicationID)
	if table == "alert_deliveries" {
		return where + fmt.Sprintf(` AND EXISTS (SELECT 1 FROM event_ingest_outbox AS owner WHERE owner.id = %s.event_id AND owner.application_id = $2)`, alias), args
	}
	return where + fmt.Sprintf(` AND %s.application_id = $2`, alias), args
}

func normalizeSettingKey(key string) string {
	return strings.ToLower(strings.TrimSpace(key))
}
