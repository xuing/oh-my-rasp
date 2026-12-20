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

// alertRuleReadSQL selects the live rules of the organization that the scope
// may see, with the newest delivery of each among the deliveries the caller may
// see: its scope, the application filter and live applications. Rules of a
// deleted application are gone, as in the memory store. The application filter
// narrows the deliveries only; ListAlertRules narrows the rules itself.
func (s *Store) alertRuleReadSQL(scope tenancy.Scope, applicationID string) (string, []any) {
	args := []any{s.organizationID}
	deliveryFilter, ruleFilter := "", ""
	if scope != nil {
		args = append(args, []string(scope))
		deliveryFilter = fmt.Sprintf(" AND d.application_id = ANY($%d::text[])", len(args))
		ruleFilter = fmt.Sprintf(" AND (r.application_id IS NULL OR r.application_id = ANY($%d::text[]))", len(args))
	}
	if applicationID != "" {
		args = append(args, applicationID)
		deliveryFilter += fmt.Sprintf(" AND d.application_id = $%d", len(args))
	}
	query := `
	SELECT r.id, COALESCE(r.application_id, ''), r.name, r.description, r.enabled, r.event_type, r.severity, r.condition, r.legacy_condition, r.target,
		r.created_at, r.updated_at, ld.status, ld.created_at
	FROM alert_rules r
	LEFT JOIN applications a ON a.id = r.application_id
	LEFT JOIN LATERAL (
		SELECT d.status, d.created_at FROM alert_deliveries d
		LEFT JOIN applications da ON da.id = d.application_id
		WHERE d.alert_rule_id = r.id AND (d.application_id IS NULL OR da.deleted_at IS NULL)` + deliveryFilter + `
		ORDER BY d.created_at DESC, d.id DESC LIMIT 1
	) ld ON true
	WHERE r.organization_id = $1 AND r.deleted_at IS NULL AND (r.application_id IS NULL OR a.deleted_at IS NULL)` + ruleFilter
	return query, args
}

func (s *Store) ListAlertRules(ctx context.Context, queries ...control.AlertRuleQuery) ([]control.AlertRule, error) {
	query := first(queries)
	sqlQuery, args := s.alertRuleReadSQL(query.Scope, query.ApplicationID)
	if query.ApplicationID != "" {
		args = append(args, query.ApplicationID)
		sqlQuery += fmt.Sprintf(" AND (r.application_id IS NULL OR r.application_id = $%d)", len(args))
	}
	rows, err := s.db.QueryContext(ctx, sqlQuery+" ORDER BY r.name, r.id", args...)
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
	return s.readAlertRule(ctx, s.db, alertRuleID, "")
}

// readAlertRule reads one live rule the caller may see; lock is
// "FOR NO KEY UPDATE OF r" to hold the row for a write, which inserts that
// reference the rule (their foreign-key check) do not wait for.
func (s *Store) readAlertRule(ctx context.Context, q queryer, alertRuleID string, lock string) (control.AlertRule, error) {
	sqlQuery, args := s.alertRuleReadSQL(tenancy.FromContext(ctx), "")
	args = append(args, alertRuleID)
	rule, err := scanAlertRuleWithLastDelivery(q.QueryRowContext(ctx, sqlQuery+fmt.Sprintf(" AND r.id = $%d ", len(args))+lock, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return control.AlertRule{}, control.ErrNotFound
	}
	return rule, err
}

func (s *Store) CreateAlertRule(ctx context.Context, actorID string, input control.AlertRule) (control.AlertRule, error) {
	rule, err := control.PrepareAlertRule(input, s.now().UTC())
	if err != nil {
		return control.AlertRule{}, err
	}
	if !tenancy.FromContext(ctx).Allows(rule.ApplicationID) {
		return control.AlertRule{}, control.ErrForbidden
	}
	rule.ID = control.NewID("alr")
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AlertRule{}, err
	}
	defer rollback(tx)
	if rule.ApplicationID != "" {
		// Shared, so deleting the application waits for the rule or refuses it.
		live, err := rowExists(ctx, tx, `SELECT 1 FROM applications WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR SHARE`, rule.ApplicationID, s.organizationID)
		if err != nil {
			return control.AlertRule{}, err
		}
		if !live {
			return control.AlertRule{}, control.InvalidField("/application_id", control.FieldNotFound, "does not name an application")
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO alert_rules (
			id, organization_id, application_id, name, description, enabled, event_type, severity,
			condition, legacy_condition, target, created_by, created_at, updated_at
		)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, ''), $13, $14)
	`, rule.ID, s.organizationID, rule.ApplicationID, rule.Name, rule.Description, rule.Enabled, rule.EventType, rule.Severity, rule.Condition, rule.LegacyCondition, rule.Target, actorID, rule.CreatedAt.UTC(), rule.UpdatedAt.UTC()); err != nil {
		return control.AlertRule{}, err
	}
	if err := s.audit(ctx, tx, actorID, "alert_rule.create", rule.ID, map[string]any{"name": rule.Name, "severity": rule.Severity}); err != nil {
		return control.AlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AlertRule{}, err
	}
	return rule, nil
}

func (s *Store) UpdateAlertRule(ctx context.Context, actorID string, alertRuleID string, patch control.AlertRulePatch) (control.AlertRule, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AlertRule{}, err
	}
	defer rollback(tx)
	current, err := s.readAlertRule(ctx, tx, alertRuleID, "FOR NO KEY UPDATE OF r")
	if err != nil {
		return control.AlertRule{}, err
	}
	if !tenancy.FromContext(ctx).Allows(current.ApplicationID) {
		return control.AlertRule{}, control.ErrForbidden
	}
	updated, err := control.ApplyAlertRulePatch(current, patch, s.now().UTC())
	if err != nil {
		return control.AlertRule{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE alert_rules
		SET name = $3, description = $4, enabled = $5, event_type = $6, severity = $7, condition = $8, legacy_condition = $9, target = $10, updated_at = $11,
			activation = activation + CASE WHEN enabled AND NOT $5 THEN 1 ELSE 0 END
		WHERE id = $1 AND organization_id = $2
	`, alertRuleID, s.organizationID, updated.Name, updated.Description, updated.Enabled, updated.EventType, updated.Severity, updated.Condition, updated.LegacyCondition, updated.Target, updated.UpdatedAt.UTC()); err != nil {
		return control.AlertRule{}, err
	}
	if !updated.Enabled {
		if err := s.cancelQueuedAlertDeliveries(ctx, tx, alertRuleID); err != nil {
			return control.AlertRule{}, err
		}
	}
	if err := s.audit(ctx, tx, actorID, "alert_rule.update", alertRuleID, map[string]any{"name": updated.Name, "enabled": updated.Enabled}); err != nil {
		return control.AlertRule{}, err
	}
	result, err := s.readAlertRule(ctx, tx, alertRuleID, "")
	if err != nil {
		return control.AlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AlertRule{}, err
	}
	return result, nil
}

// DeleteAlertRule keeps the row, so past deliveries still name their rule.
func (s *Store) DeleteAlertRule(ctx context.Context, actorID string, alertRuleID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	current, err := s.readAlertRule(ctx, tx, alertRuleID, "FOR NO KEY UPDATE OF r")
	if err != nil {
		return err
	}
	if !tenancy.FromContext(ctx).Allows(current.ApplicationID) {
		return control.ErrForbidden
	}
	if _, err := tx.ExecContext(ctx, `UPDATE alert_rules SET deleted_at = $3, activation = activation + 1 WHERE id = $1 AND organization_id = $2`, alertRuleID, s.organizationID, s.now().UTC()); err != nil {
		return err
	}
	if err := s.cancelQueuedAlertDeliveries(ctx, tx, alertRuleID); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, actorID, "alert_rule.delete", alertRuleID, map[string]any{"name": current.Name}); err != nil {
		return err
	}
	return tx.Commit()
}

// cancelQueuedAlertDeliveries cancels the rule's deliveries that have not
// begun to send, including one a worker has claimed, whose send is then
// refused and whose completion loses its lease. The caller holds the rule row,
// which ingest, dispatch and completion take FOR SHARE before they write a
// delivery of the rule, so each of them either committed before (and this
// sees what it wrote) or waits and then sees the rule's new activation. A
// delivery in flight is left to finish and record what happened.
func (s *Store) cancelQueuedAlertDeliveries(ctx context.Context, tx *sql.Tx, alertRuleID string) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries d
		SET `+cancelledAlertDeliverySQL+`
		WHERE d.organization_id = $1 AND d.alert_rule_id = $2 AND `+unsentAlertDeliverySQL+`
	`, s.organizationID, alertRuleID)
	return err
}

// endApplicationAlerting ends a deleted application's alerting, as a rule's
// disable or delete ends the rule's: the rules the application owns leave
// their activation, and every delivery of the application or of its rules
// that has not begun to send (one a worker claimed included) is cancelled. A
// send in flight finishes and records how it ended. The rows stay, hidden
// from every read with their application.
//
// The caller has marked the application deleted and holds its row. Rules come
// next and deliveries last, the order rule writes, ingest, dispatch and
// completion take them in, and the rule update waits for any of them that
// holds one of the rules FOR SHARE, so the cancel sees what they wrote.
func (s *Store) endApplicationAlerting(ctx context.Context, tx *sql.Tx, appID string) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE alert_rules SET activation = activation + 1
		WHERE organization_id = $1 AND application_id = $2 AND deleted_at IS NULL
	`, s.organizationID, appID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries d
		SET `+cancelledAlertDeliverySQL+`
		WHERE d.organization_id = $1 AND `+unsentAlertDeliverySQL+`
			AND (d.application_id = $2 OR d.alert_rule_id IN (SELECT r.id FROM alert_rules r WHERE r.organization_id = $1 AND r.application_id = $2))
	`, s.organizationID, appID)
	return err
}

// Conditions on a delivery d, shared by every statement that decides whether
// it may be sent. Leases are compared with clock_timestamp(), the database's
// clock at the moment the row is examined, so a worker's clock cannot stretch
// one, and a statement that waited for a lock examines the row after the wait
// (see lockAlertDelivery).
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
		WHERE d.organization_id = $1 AND (d.application_id IS NULL OR a.deleted_at IS NULL)
	`
	filters, args := query.Scope.PostgreSQL("d.application_id", nil, []any{s.organizationID})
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
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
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
	rows, err := s.db.QueryContext(ctx, `
		WITH due AS (
			SELECT d.id, `+sendableAlertDeliverySQL+` AS sendable
			FROM alert_deliveries d
			WHERE d.organization_id = $1
				AND d.status = 'queued'
				AND (d.next_attempt_at IS NULL OR d.next_attempt_at <= clock_timestamp())
				AND (d.lease_until IS NULL OR d.lease_until <= clock_timestamp())
			ORDER BY d.created_at, d.id
			LIMIT $2
			FOR UPDATE OF d SKIP LOCKED
		), cancelled AS (
			UPDATE alert_deliveries d SET `+cancelledAlertDeliverySQL+`
			FROM due WHERE d.id = due.id AND NOT due.sendable
		), claimed AS (
			UPDATE alert_deliveries d
			SET claimed_by = $3, lease_until = clock_timestamp() + $4::bigint * interval '1 microsecond', dispatching_at = NULL
			FROM due WHERE d.id = due.id AND due.sendable
			RETURNING `+alertDeliveryLeaseColumns+`
		)
		SELECT * FROM claimed ORDER BY created_at, id
	`, s.organizationID, limit, workerID, leaseTTL.Microseconds())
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
}

// BeginAlertDispatch marks a claimed delivery as sending, in a transaction
// that first takes its rule FOR SHARE and then the delivery: a disable or
// delete holding the rule is waited for, and its new activation then refuses
// the send, as does a lease that ran out during any wait. No transaction spans
// the HTTP send.
func (s *Store) BeginAlertDispatch(ctx context.Context, workerID string, deliveryID string, sendWithin time.Duration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if found, err := s.lockAlertDelivery(ctx, tx, deliveryID); err != nil {
		return err
	} else if !found {
		return control.ErrLeaseLost
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries d
		SET dispatching_at = clock_timestamp(),
			lease_until = GREATEST(d.lease_until, clock_timestamp() + $4::bigint * interval '1 microsecond')
		WHERE d.id = $1 AND d.organization_id = $2 AND d.status = 'queued' AND d.claimed_by = $3
			AND d.lease_until > clock_timestamp() AND d.dispatching_at IS NULL AND `+sendableAlertDeliverySQL+`
	`, deliveryID, s.organizationID, strings.TrimSpace(workerID), sendWithin.Microseconds())
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 1 {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries d SET `+cancelledAlertDeliverySQL+`
		WHERE d.id = $1 AND d.organization_id = $2 AND `+unsentAlertDeliverySQL+` AND NOT `+sendableAlertDeliverySQL+`
	`, deliveryID, s.organizationID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return control.ErrLeaseLost
}

// CompleteAlertDelivery records how a send ended, under the same locks as
// BeginAlertDispatch, so a send that did not deliver is retried or failed
// only if the rule's activation did not end meanwhile, and is cancelled
// otherwise.
func (s *Store) CompleteAlertDelivery(ctx context.Context, workerID string, deliveryID string, status string, lastError string, retryAfter time.Duration) (control.AlertDelivery, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return control.AlertDelivery{}, fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	if status != "delivered" && status != "failed" && status != "queued" {
		return control.AlertDelivery{}, fmt.Errorf("%w: alert delivery status is not supported", control.ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AlertDelivery{}, err
	}
	defer rollback(tx)
	if found, err := s.lockAlertDelivery(ctx, tx, deliveryID); err != nil {
		return control.AlertDelivery{}, err
	} else if !found {
		return control.AlertDelivery{}, control.ErrNotFound
	}
	delivery, err := scanAlertDeliveryWithLease(tx.QueryRowContext(ctx, `
		UPDATE alert_deliveries d
		SET status = CASE WHEN $4::text = 'delivered' THEN 'delivered' WHEN `+sendableAlertDeliverySQL+` THEN $4::text ELSE 'cancelled' END,
			attempts = GREATEST(d.attempts, d.attempt_count) + 1,
			attempt_count = GREATEST(d.attempts, d.attempt_count) + 1,
			last_error = '',
			sanitized_last_error = $5,
			delivered_at = CASE WHEN $4::text = 'delivered' THEN clock_timestamp() END,
			next_attempt_at = CASE WHEN $4::text = 'queued' AND `+sendableAlertDeliverySQL+` THEN clock_timestamp() + $6::bigint * interval '1 microsecond' END,
			claimed_by = NULL,
			lease_until = NULL,
			dispatching_at = NULL
		WHERE d.id = $1 AND d.organization_id = $2 AND d.status = 'queued' AND d.claimed_by = $3
			AND d.lease_until > clock_timestamp() AND d.dispatching_at IS NOT NULL
		RETURNING `+alertDeliveryLeaseColumns,
		deliveryID, s.organizationID, workerID, status, strings.TrimSpace(lastError), retryAfter.Microseconds()))
	if errors.Is(err, sql.ErrNoRows) {
		return control.AlertDelivery{}, control.ErrLeaseLost
	}
	if err != nil {
		return control.AlertDelivery{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AlertDelivery{}, err
	}
	return delivery, nil
}

// lockAlertDelivery takes the rule that queued the delivery FOR SHARE and then
// the delivery's row: rule before delivery is the order disable and delete
// take them in. It reports whether the delivery exists. The caller decides
// what happens to the delivery in a statement of its own, which reads the row,
// the rule and the database's clock after both waits: a statement that waits
// for a row's lock acts on what it read before the wait, unless the
// transaction it waited for changed the row and committed.
func (s *Store) lockAlertDelivery(ctx context.Context, tx *sql.Tx, deliveryID string) (bool, error) {
	var one int
	err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM alert_rules
		WHERE id = (SELECT alert_rule_id FROM alert_deliveries WHERE id = $1 AND organization_id = $2)
		FOR SHARE
	`, deliveryID, s.organizationID).Scan(&one)
	if err == nil {
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM alert_deliveries WHERE id = $1 AND organization_id = $2 FOR NO KEY UPDATE`, deliveryID, s.organizationID).Scan(&one)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// queueAlertDeliveries queues a delivery of the event for every rule it fires,
// with the rule's owner and activation as they are now. The rules come from
// listEnabledAlertRulesForEvent in the same transaction, which holds them
// FOR SHARE until it commits, so a rule disabled or deleted meanwhile waits
// and then cancels what this queued.
func (s *Store) queueAlertDeliveries(ctx context.Context, tx *sql.Tx, rules []control.AlertRule, event control.SecurityEvent, now time.Time) error {
	for _, rule := range rules {
		if !control.MatchAlertRule(rule, event) {
			continue
		}
		delivery := control.NewAlertDelivery(rule, event, now)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_deliveries (
				id, organization_id, application_id, alert_rule_id, alert_rule_name, event_id, event_type,
				severity, target, status, created_at, rule_application_id, ownership_known, rule_activation
			)
			VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, ''), true, $13)
			ON CONFLICT (alert_rule_id, event_id) DO NOTHING
		`, delivery.ID, s.organizationID, delivery.ApplicationID, delivery.AlertRuleID, delivery.AlertRuleName, delivery.EventID, delivery.EventType,
			delivery.Severity, delivery.Target, delivery.Status, delivery.CreatedAt.UTC(), delivery.RuleApplicationID, delivery.RuleActivation); err != nil {
			return err
		}
	}
	return nil
}

// listEnabledAlertRulesForEvent reads the rules an event of the application
// may fire, none when the application was deleted: an ingest authorized
// before the delete may run after it.
func (s *Store) listEnabledAlertRulesForEvent(ctx context.Context, q queryer, eventType string, applicationID string) ([]control.AlertRule, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, legacy_condition, target, created_at, updated_at, activation
		FROM alert_rules
		WHERE organization_id = $1
			AND enabled = true
			AND deleted_at IS NULL
			AND event_type = $2
			AND (application_id IS NULL OR application_id = $3)
			AND ($3 = '' OR EXISTS (SELECT 1 FROM applications a WHERE a.id = $3 AND a.organization_id = $1 AND a.deleted_at IS NULL))
		ORDER BY name
		FOR SHARE
	`, s.organizationID, eventType, strings.TrimSpace(applicationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []control.AlertRule
	for rows.Next() {
		var rule control.AlertRule
		if err := rows.Scan(&rule.ID, &rule.ApplicationID, &rule.Name, &rule.Description, &rule.Enabled, &rule.EventType, &rule.Severity,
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
	err := row.Scan(&rule.ID, &rule.ApplicationID, &rule.Name, &rule.Description, &rule.Enabled, &rule.EventType, &rule.Severity,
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
