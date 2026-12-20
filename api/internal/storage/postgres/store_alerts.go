package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// alertRuleReadSQL selects the live rules the scope may see, with the newest
// delivery of each among the deliveries the caller may see: its scope, the
// application filter and live applications. Rules of a deleted application
// are gone. The application filter narrows the deliveries only;
// ListAlertRules narrows the rules itself.
func alertRuleReadSQL(scope tenancy.Scope, applicationID string) (string, []any) {
	var args []any
	deliveryFilter, ruleFilter := "", ""
	if !scope.IsAll() {
		args = append(args, scope.IDs())
		deliveryFilter = fmt.Sprintf(" AND d.application_id = ANY($%d::text[])", len(args))
		ruleFilter = fmt.Sprintf(" AND (r.application_id IS NULL OR r.application_id = ANY($%d::text[]))", len(args))
	}
	if applicationID != "" {
		args = append(args, applicationID)
		deliveryFilter += fmt.Sprintf(" AND d.application_id = $%d", len(args))
	}
	query := `
	SELECT r.revision, r.id, COALESCE(r.application_id, ''), r.name, r.description, r.enabled, r.event_type, r.severity, r.condition, r.legacy_condition, r.target,
		r.created_at, r.updated_at, ld.status, ld.created_at
	FROM alert_rules r
	LEFT JOIN applications a ON a.id = r.application_id
	LEFT JOIN LATERAL (
		SELECT d.status, d.created_at FROM alert_deliveries d
		LEFT JOIN applications da ON da.id = d.application_id
		WHERE d.alert_rule_id = r.id AND (d.application_id IS NULL OR da.deleted_at IS NULL)` + deliveryFilter + `
		ORDER BY d.created_at DESC, d.id DESC LIMIT 1
	) ld ON true
	WHERE r.deleted_at IS NULL AND (r.application_id IS NULL OR a.deleted_at IS NULL)` + ruleFilter
	return query, args
}

// oneAlertRuleSQL selects the live rule alertRuleID if the scope may see it.
func oneAlertRuleSQL(scope tenancy.Scope, alertRuleID string) (string, []any) {
	query, args := alertRuleReadSQL(scope, "")
	args = append(args, alertRuleID)
	return query + fmt.Sprintf(" AND r.id = $%d", len(args)), args
}

func (s *Store) ListAlertRules(ctx context.Context, queries ...control.AlertRuleQuery) ([]control.AlertRule, error) {
	query := first(queries)
	sqlQuery, args := alertRuleReadSQL(query.Scope, query.ApplicationID)
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		sqlQuery += fmt.Sprintf(" AND (r.application_id IS NULL OR r.application_id = $%d)", len(args))
	}
	rows, err := s.one().QueryContext(ctx, sqlQuery+" ORDER BY r.name, r.id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []control.AlertRule
	for rows.Next() {
		rule, err := scanAlertRuleWithLastDelivery(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (s *Store) GetAlertRule(ctx context.Context, alertRuleID string) (control.AlertRule, error) {
	query, args := oneAlertRuleSQL(tenancy.FromContext(ctx), alertRuleID)
	return alertRuleFound(scanAlertRuleWithLastDelivery(s.one().QueryRowContext(ctx, query, args...)))
}

// readAlertRule reads one live rule the caller may see inside a writer's
// transaction.
func readAlertRule(ctx context.Context, tx *sql.Tx, alertRuleID string) (control.AlertRule, error) {
	query, args := oneAlertRuleSQL(tenancy.FromContext(ctx), alertRuleID)
	return alertRuleFound(scanAlertRuleWithLastDelivery(tx.QueryRowContext(ctx, query, args...)))
}

func alertRuleFound(rule control.AlertRule, err error) (control.AlertRule, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return control.AlertRule{}, control.ErrNotFound
	}
	return rule, err
}

// writableAlertRule reads the rule a console change edits: one the caller may
// see, and of an application the caller may change (a rule of every
// application needs access to every application).
func writableAlertRule(ctx context.Context, tx *sql.Tx, alertRuleID string) (control.AlertRule, error) {
	rule, err := readAlertRule(ctx, tx, alertRuleID)
	if err != nil {
		return control.AlertRule{}, err
	}
	if !tenancy.FromContext(ctx).Allows(rule.ApplicationID) {
		return control.AlertRule{}, control.ErrForbidden
	}
	return rule, nil
}

func (s *Store) CreateAlertRule(ctx context.Context, input control.AlertRule) (control.AlertRule, error) {
	rule, err := control.PrepareAlertRule(input, s.now().UTC())
	if err != nil {
		return control.AlertRule{}, err
	}
	rule.ID, rule.Revision = control.NewID("alr"), 1
	err = s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		if !tenancy.FromContext(ctx).Allows(rule.ApplicationID) {
			return control.ErrForbidden
		}
		if rule.ApplicationID != "" {
			live, err := rowExists(ctx, tx, `SELECT 1 FROM applications WHERE id = $1 AND deleted_at IS NULL`, rule.ApplicationID)
			if err != nil {
				return err
			}
			if !live {
				return control.InvalidField("/application_id", control.FieldNotFound, "does not name an application")
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_rules (
				id, application_id, name, description, enabled, event_type, severity,
				condition, legacy_condition, target, created_by, created_at, updated_at, revision
			)
			VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), $12, $13, $14)
		`, rule.ID, rule.ApplicationID, rule.Name, rule.Description, rule.Enabled, rule.EventType, rule.Severity, rule.Condition, rule.LegacyCondition, rule.Target,
			callerActor(ctx).ID, rule.CreatedAt.UTC(), rule.UpdatedAt.UTC(), rule.Revision); err != nil {
			return err
		}
		return s.audit(ctx, tx, "alert_rule.create", rule.ID, map[string]any{"name": rule.Name, "severity": rule.Severity})
	})
	if err != nil {
		return control.AlertRule{}, err
	}
	return rule, nil
}

// UpdateAlertRule applies the patch to the rule as it is now, if the patch was
// prepared against its current revision. Disabling the rule ends its
// activation and cancels what it queued.
func (s *Store) UpdateAlertRule(ctx context.Context, alertRuleID string, patch control.AlertRulePatch) (control.AlertRule, error) {
	return within(ctx, s, console, func(ctx context.Context, tx *sql.Tx) (control.AlertRule, error) {
		current, err := writableAlertRule(ctx, tx, alertRuleID)
		if err != nil {
			return control.AlertRule{}, err
		}
		if err := revise("alert rule", current, current.Revision, patch.ExpectedRevision); err != nil {
			return control.AlertRule{}, err
		}
		updated, err := control.ApplyAlertRulePatch(current, patch, s.now().UTC())
		if err != nil {
			return control.AlertRule{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_rules
			SET name = $2, description = $3, enabled = $4, event_type = $5, severity = $6, condition = $7, legacy_condition = $8, target = $9, updated_at = $10,
				revision = revision + 1, activation = activation + CASE WHEN enabled AND NOT $4 THEN 1 ELSE 0 END
			WHERE id = $1
		`, alertRuleID, updated.Name, updated.Description, updated.Enabled, updated.EventType, updated.Severity, updated.Condition, updated.LegacyCondition, updated.Target, updated.UpdatedAt.UTC()); err != nil {
			return control.AlertRule{}, err
		}
		if !updated.Enabled {
			if err := cancelQueuedAlertDeliveries(ctx, tx, alertRuleID); err != nil {
				return control.AlertRule{}, err
			}
		}
		if err := s.audit(ctx, tx, "alert_rule.update", alertRuleID, map[string]any{"name": updated.Name, "enabled": updated.Enabled}); err != nil {
			return control.AlertRule{}, err
		}
		return readAlertRule(ctx, tx, alertRuleID)
	})
}

// DeleteAlertRule keeps the row, so past deliveries still name their rule.
func (s *Store) DeleteAlertRule(ctx context.Context, alertRuleID string) error {
	return s.transact(ctx, console, func(ctx context.Context, tx *sql.Tx) error {
		current, err := writableAlertRule(ctx, tx, alertRuleID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alert_rules SET deleted_at = $2, activation = activation + 1 WHERE id = $1`, alertRuleID, s.now().UTC()); err != nil {
			return err
		}
		if err := cancelQueuedAlertDeliveries(ctx, tx, alertRuleID); err != nil {
			return err
		}
		return s.audit(ctx, tx, "alert_rule.delete", alertRuleID, map[string]any{"name": current.Name})
	})
}

// cancelQueuedAlertDeliveries cancels the rule's deliveries that have not
// begun to send, including one a worker has claimed, whose send is then
// refused and whose completion loses its lease. A delivery in flight is left
// to finish and record what happened.
func cancelQueuedAlertDeliveries(ctx context.Context, tx *sql.Tx, alertRuleID string) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries d
		SET `+cancelledAlertDeliverySQL+`
		WHERE d.alert_rule_id = $1 AND `+unsentAlertDeliverySQL+`
	`, alertRuleID)
	return err
}

// endApplicationAlerting ends a deleted application's alerting, as a rule's
// disable or delete ends the rule's: the rules the application owns leave
// their activation, and every delivery of the application or of its rules
// that has not begun to send (one a worker claimed included) is cancelled. A
// send in flight finishes and records how it ended. The rows stay, hidden
// from every read with their application. The caller has marked the
// application deleted.
func (s *Store) endApplicationAlerting(ctx context.Context, tx *sql.Tx, appID string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE alert_rules SET activation = activation + 1
		WHERE application_id = $1 AND deleted_at IS NULL
	`, appID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries d
		SET `+cancelledAlertDeliverySQL+`
		WHERE `+unsentAlertDeliverySQL+`
			AND (d.application_id = $1 OR d.alert_rule_id IN (SELECT r.id FROM alert_rules r WHERE r.application_id = $1))
	`, appID)
	return err
}

// Conditions on a delivery d, shared by every statement that decides whether
// it may be sent. Leases are compared with clock_timestamp(), the database's
// clock at the moment the row is examined, so a worker's clock cannot stretch
// one. The rules and applications they read cannot change while a worker
// holds the installation lock shared, and a statement that waits for another
// worker's write of the delivery examines the row again after the wait.
const (
	// sendableAlertDeliverySQL holds while the rule that queued d is in the
	// activation that queued it, and both the rule's application and d's, if
	// any, are live. They differ only for a rule moved to another application
	// before deliveries recorded their rule's owner.
	sendableAlertDeliverySQL = `(EXISTS (
			SELECT 1 FROM alert_rules r
			WHERE r.id = d.alert_rule_id AND r.enabled AND r.deleted_at IS NULL AND r.activation = d.rule_activation
				AND (r.application_id IS NULL OR EXISTS (SELECT 1 FROM applications ra WHERE ra.id = r.application_id AND ra.deleted_at IS NULL)))
		AND (d.application_id IS NULL OR EXISTS (SELECT 1 FROM applications a WHERE a.id = d.application_id AND a.deleted_at IS NULL)))`
	// unsentAlertDeliverySQL holds while d is queued and no worker is sending
	// it under a lease that still holds.
	unsentAlertDeliverySQL    = `d.status = 'queued' AND NOT (d.dispatching_at IS NOT NULL AND d.lease_until > clock_timestamp())`
	cancelledAlertDeliverySQL = `status = 'cancelled', claimed_by = NULL, lease_until = NULL, next_attempt_at = NULL, dispatching_at = NULL`
	// alertDeliveryErrorColumns are a delivery's error and whether the worker
	// of this version worded it: that worker writes sanitized_last_error and
	// empties last_error, so last_error holds only what an earlier version,
	// or an earlier replica during an upgrade, recorded.
	alertDeliveryErrorColumns = `CASE WHEN d.last_error <> '' THEN d.last_error ELSE d.sanitized_last_error END, d.last_error = ''`
	alertDeliveryLeaseColumns = `d.id, COALESCE(d.application_id, ''), d.alert_rule_id, d.alert_rule_name, d.event_id, d.event_type, d.severity,
		d.target, d.status, GREATEST(d.attempts, d.attempt_count), ` + alertDeliveryErrorColumns + `, d.created_at, d.delivered_at,
		COALESCE(d.claimed_by, ''), d.lease_until, d.next_attempt_at`
)

func (s *Store) ListAlertDeliveries(ctx context.Context, queries ...control.AlertDeliveryQuery) ([]control.AlertDelivery, error) {
	query := first(queries)
	sqlQuery := `
		SELECT d.id, COALESCE(d.application_id, ''), CASE WHEN r.deleted_at IS NULL THEN d.alert_rule_id ELSE '' END,
			d.alert_rule_name, d.event_id, d.event_type, d.severity, d.target, d.status,
			GREATEST(d.attempts, d.attempt_count), ` + alertDeliveryErrorColumns + `, d.created_at, d.delivered_at,
			COALESCE(d.rule_application_id, '')
		FROM alert_deliveries d
		JOIN alert_rules r ON r.id = d.alert_rule_id
		LEFT JOIN applications a ON a.id = d.application_id
		WHERE (d.application_id IS NULL OR a.deleted_at IS NULL)
	`
	filters, args := query.Scope.PostgreSQL("d.application_id", nil, nil)
	if len(filters) > 0 {
		sqlQuery += " AND " + filters[0]
	}
	for _, filter := range []struct{ column, value string }{{"d.application_id", query.ApplicationID}, {"d.alert_rule_id", query.RuleID}, {"d.status", query.Status}} {
		if filter.value != "" {
			args = append(args, filter.value)
			sqlQuery += fmt.Sprintf(" AND %s = $%d", filter.column, len(args))
		}
	}
	if after := query.After; after != nil {
		args = append(args, after.CreatedAt.UTC(), after.ID)
		sqlQuery += fmt.Sprintf(" AND (d.created_at, d.id) < ($%d, $%d)", len(args)-1, len(args))
	}
	sqlQuery += " ORDER BY d.created_at DESC, d.id DESC"
	if query.Limit > 0 {
		args = append(args, query.Limit)
		sqlQuery += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.one().QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var deliveries []control.AlertDelivery
	for rows.Next() {
		delivery, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		deliveries = append(deliveries, delivery)
	}
	return deliveries, rows.Err()
}

// ClaimAlertDeliveries leases due deliveries in one statement and commits
// before any HTTP I/O begins. Rows another claim holds are skipped. Due
// deliveries that are no longer sendable are cancelled by the same statement,
// from the same reading of their rules.
func (s *Store) ClaimAlertDeliveries(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) ([]control.AlertDelivery, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return nil, fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	if limit <= 0 {
		limit = 50
	}
	if leaseTTL <= 0 {
		leaseTTL = 60 * time.Second
	}
	return within(ctx, s, alertDeliveryJob, func(ctx context.Context, tx *sql.Tx) ([]control.AlertDelivery, error) {
		rows, err := tx.QueryContext(ctx, `
			WITH due AS (
				SELECT d.id, `+sendableAlertDeliverySQL+` AS sendable
				FROM alert_deliveries d
				WHERE d.status = 'queued'
					AND (d.next_attempt_at IS NULL OR d.next_attempt_at <= clock_timestamp())
					AND (d.lease_until IS NULL OR d.lease_until <= clock_timestamp())
				ORDER BY d.created_at, d.id
				LIMIT $1
				FOR UPDATE OF d SKIP LOCKED
			), cancelled AS (
				UPDATE alert_deliveries d SET `+cancelledAlertDeliverySQL+`
				FROM due WHERE d.id = due.id AND NOT due.sendable
			), claimed AS (
				UPDATE alert_deliveries d
				SET claimed_by = $2, lease_until = clock_timestamp() + $3::bigint * interval '1 microsecond', dispatching_at = NULL
				FROM due WHERE d.id = due.id AND due.sendable
				RETURNING `+alertDeliveryLeaseColumns+`
			)
			SELECT * FROM claimed ORDER BY created_at, id
		`, limit, workerID, leaseTTL.Microseconds())
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		deliveries := make([]control.AlertDelivery, 0, limit)
		for rows.Next() {
			delivery, err := scanAlertDeliveryWithLease(rows)
			if err != nil {
				return nil, err
			}
			deliveries = append(deliveries, delivery)
		}
		return deliveries, rows.Err()
	})
}

// BeginAlertDispatch marks a claimed delivery as sending, while its lease
// holds and it may still be sent; otherwise it cancels the delivery if it may
// no longer be sent and answers control.ErrLeaseLost. No transaction spans the
// HTTP send.
func (s *Store) BeginAlertDispatch(ctx context.Context, workerID string, deliveryID string, sendWithin time.Duration) error {
	begun, err := within(ctx, s, alertDeliveryJob, func(ctx context.Context, tx *sql.Tx) (bool, error) {
		result, err := tx.ExecContext(ctx, `
			UPDATE alert_deliveries d
			SET dispatching_at = clock_timestamp(),
				lease_until = GREATEST(d.lease_until, clock_timestamp() + $3::bigint * interval '1 microsecond')
			WHERE d.id = $1 AND d.status = 'queued' AND d.claimed_by = $2
				AND d.lease_until > clock_timestamp() AND d.dispatching_at IS NULL AND `+sendableAlertDeliverySQL+`
		`, deliveryID, strings.TrimSpace(workerID), sendWithin.Microseconds())
		if err != nil {
			return false, err
		}
		if affected, err := result.RowsAffected(); err != nil || affected == 1 {
			return err == nil, err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE alert_deliveries d SET `+cancelledAlertDeliverySQL+`
			WHERE d.id = $1 AND `+unsentAlertDeliverySQL+` AND NOT `+sendableAlertDeliverySQL+`
		`, deliveryID)
		return false, err
	})
	if err != nil {
		return err
	}
	if !begun {
		return control.ErrLeaseLost
	}
	return nil
}

// CompleteAlertDelivery records how a send ended. A send that did not deliver
// is retried or failed while the delivery may still be sent, and cancelled
// otherwise.
func (s *Store) CompleteAlertDelivery(ctx context.Context, workerID string, deliveryID string, status string, lastError string, retryAfter time.Duration) (control.AlertDelivery, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return control.AlertDelivery{}, fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	if status != "delivered" && status != "failed" && status != "queued" {
		return control.AlertDelivery{}, fmt.Errorf("%w: alert delivery status is not supported", control.ErrInvalid)
	}
	return within(ctx, s, alertDeliveryJob, func(ctx context.Context, tx *sql.Tx) (control.AlertDelivery, error) {
		delivery, err := scanAlertDeliveryWithLease(tx.QueryRowContext(ctx, `
			UPDATE alert_deliveries d
			SET status = CASE WHEN $3::text = 'delivered' THEN 'delivered' WHEN `+sendableAlertDeliverySQL+` THEN $3::text ELSE 'cancelled' END,
				attempts = GREATEST(d.attempts, d.attempt_count) + 1,
				attempt_count = GREATEST(d.attempts, d.attempt_count) + 1,
				last_error = '',
				sanitized_last_error = $4,
				delivered_at = CASE WHEN $3::text = 'delivered' THEN clock_timestamp() END,
				next_attempt_at = CASE WHEN $3::text = 'queued' AND `+sendableAlertDeliverySQL+` THEN clock_timestamp() + $5::bigint * interval '1 microsecond' END,
				claimed_by = NULL,
				lease_until = NULL,
				dispatching_at = NULL
			WHERE d.id = $1 AND d.status = 'queued' AND d.claimed_by = $2
				AND d.lease_until > clock_timestamp() AND d.dispatching_at IS NOT NULL
			RETURNING `+alertDeliveryLeaseColumns,
			deliveryID, workerID, status, strings.TrimSpace(lastError), retryAfter.Microseconds()))
		if !errors.Is(err, sql.ErrNoRows) {
			return delivery, err
		}
		exists, err := rowExists(ctx, tx, `SELECT 1 FROM alert_deliveries WHERE id = $1`, deliveryID)
		if err != nil {
			return control.AlertDelivery{}, err
		}
		if !exists {
			return control.AlertDelivery{}, control.ErrNotFound
		}
		return control.AlertDelivery{}, control.ErrLeaseLost
	})
}

// queueAlertDeliveries queues a delivery of the event for every rule it fires,
// with the rule's owner and activation as they are now: an ingest holds the
// installation lock shared, so no rule changes before it commits. A delivery
// already queued for the rule and event stays as it is.
func queueAlertDeliveries(ctx context.Context, tx *sql.Tx, rules []control.AlertRule, event control.SecurityEvent, now time.Time) error {
	for _, rule := range rules {
		if !control.MatchAlertRule(rule, event) {
			continue
		}
		delivery := control.NewAlertDelivery(rule, event, now)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_deliveries (
				id, application_id, alert_rule_id, alert_rule_name, event_id, event_type,
				severity, target, status, created_at, rule_application_id, ownership_known, rule_activation
			)
			VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), true, $12)
			ON CONFLICT (alert_rule_id, event_id) DO NOTHING
		`, delivery.ID, delivery.ApplicationID, delivery.AlertRuleID, delivery.AlertRuleName, delivery.EventID, delivery.EventType,
			delivery.Severity, delivery.Target, delivery.Status, delivery.CreatedAt.UTC(), delivery.RuleApplicationID, delivery.RuleActivation); err != nil {
			return err
		}
	}
	return nil
}

// enabledAlertRulesForEvent reads the rules an event of the application may
// fire, none when the application was deleted.
func enabledAlertRulesForEvent(ctx context.Context, tx *sql.Tx, eventType string, applicationID string) ([]control.AlertRule, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT revision, id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, legacy_condition, target, created_at, updated_at, activation
		FROM alert_rules
		WHERE enabled = true
			AND deleted_at IS NULL
			AND event_type = $1
			AND (application_id IS NULL OR application_id = $2)
			AND ($2 = '' OR EXISTS (SELECT 1 FROM applications a WHERE a.id = $2 AND a.deleted_at IS NULL))
		ORDER BY name
	`, eventType, strings.TrimSpace(applicationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []control.AlertRule
	for rows.Next() {
		var rule control.AlertRule
		if err := rows.Scan(&rule.Revision, &rule.ID, &rule.ApplicationID, &rule.Name, &rule.Description, &rule.Enabled, &rule.EventType, &rule.Severity,
			&rule.Condition, &rule.LegacyCondition, &rule.Target, &rule.CreatedAt, &rule.UpdatedAt, &rule.Activation); err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func scanAlertRuleWithLastDelivery(row interface {
	Scan(...any) error
}) (control.AlertRule, error) {
	var rule control.AlertRule
	var status sql.NullString
	var at sql.NullTime
	err := row.Scan(&rule.Revision, &rule.ID, &rule.ApplicationID, &rule.Name, &rule.Description, &rule.Enabled, &rule.EventType, &rule.Severity,
		&rule.Condition, &rule.LegacyCondition, &rule.Target, &rule.CreatedAt, &rule.UpdatedAt, &status, &at)
	if status.Valid && at.Valid {
		rule.LastDelivery = &control.AlertRuleLastDelivery{Status: status.String, At: at.Time}
	}
	return rule, err
}

func scanAlertDelivery(row interface {
	Scan(...any) error
}) (control.AlertDelivery, error) {
	var delivery control.AlertDelivery
	var deliveredAt sql.NullTime
	err := row.Scan(
		&delivery.ID,
		&delivery.ApplicationID,
		&delivery.AlertRuleID,
		&delivery.AlertRuleName,
		&delivery.EventID,
		&delivery.EventType,
		&delivery.Severity,
		&delivery.Target,
		&delivery.Status,
		&delivery.Attempts,
		&delivery.LastError,
		&delivery.LastErrorSanitized,
		&delivery.CreatedAt,
		&deliveredAt,
		&delivery.RuleApplicationID,
	)
	if deliveredAt.Valid {
		delivery.DeliveredAt = &deliveredAt.Time
	}
	return delivery, err
}

func scanAlertDeliveryWithLease(row interface {
	Scan(...any) error
}) (control.AlertDelivery, error) {
	var delivery control.AlertDelivery
	var deliveredAt sql.NullTime
	var leaseUntil sql.NullTime
	var nextAttemptAt sql.NullTime
	err := row.Scan(
		&delivery.ID,
		&delivery.ApplicationID,
		&delivery.AlertRuleID,
		&delivery.AlertRuleName,
		&delivery.EventID,
		&delivery.EventType,
		&delivery.Severity,
		&delivery.Target,
		&delivery.Status,
		&delivery.Attempts,
		&delivery.LastError,
		&delivery.LastErrorSanitized,
		&delivery.CreatedAt,
		&deliveredAt,
		&delivery.ClaimedBy,
		&leaseUntil,
		&nextAttemptAt,
	)
	if deliveredAt.Valid {
		t := deliveredAt.Time
		delivery.DeliveredAt = &t
	}
	if leaseUntil.Valid {
		t := leaseUntil.Time
		delivery.LeaseUntil = &t
	}
	if nextAttemptAt.Valid {
		t := nextAttemptAt.Time
		delivery.NextAttemptAt = &t
	}
	return delivery, err
}
