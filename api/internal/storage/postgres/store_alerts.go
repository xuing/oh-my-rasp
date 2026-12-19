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
	SELECT r.id, COALESCE(r.application_id, ''), r.name, r.description, r.enabled, r.event_type, r.severity, r.condition, r.target,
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

// readAlertRule reads one live rule the caller may see; lock is "FOR UPDATE OF r"
// to hold the row for a write.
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
			condition, target, created_by, created_at, updated_at
		)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), $12, $13)
	`, rule.ID, s.organizationID, rule.ApplicationID, rule.Name, rule.Description, rule.Enabled, rule.EventType, rule.Severity, rule.Condition, rule.Target, actorID, rule.CreatedAt.UTC(), rule.UpdatedAt.UTC()); err != nil {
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
	current, err := s.readAlertRule(ctx, tx, alertRuleID, "FOR UPDATE OF r")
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
		SET name = $3, description = $4, enabled = $5, event_type = $6, severity = $7, condition = $8, target = $9, updated_at = $10
		WHERE id = $1 AND organization_id = $2
	`, alertRuleID, s.organizationID, updated.Name, updated.Description, updated.Enabled, updated.EventType, updated.Severity, updated.Condition, updated.Target, updated.UpdatedAt.UTC()); err != nil {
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
	current, err := s.readAlertRule(ctx, tx, alertRuleID, "FOR UPDATE OF r")
	if err != nil {
		return err
	}
	if !tenancy.FromContext(ctx).Allows(current.ApplicationID) {
		return control.ErrForbidden
	}
	if _, err := tx.ExecContext(ctx, `UPDATE alert_rules SET deleted_at = $3 WHERE id = $1 AND organization_id = $2`, alertRuleID, s.organizationID, s.now().UTC()); err != nil {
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
// and ingest reads rules FOR SHARE, so no delivery is queued for the rule after
// this commits. A delivery in flight (dispatching under a live lease) is left
// to finish and record what happened. Rows another statement holds are waited
// for, so a claim in progress is cancelled once it commits.
func (s *Store) cancelQueuedAlertDeliveries(ctx context.Context, tx *sql.Tx, alertRuleID string) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries
		SET `+cancelledAlertDeliverySQL+`
		WHERE organization_id = $1 AND alert_rule_id = $2 AND status = 'queued'
			AND NOT (dispatching_at IS NOT NULL AND lease_until > $3)
	`, s.organizationID, alertRuleID, s.now().UTC())
	return err
}

// cancelUnsendableAlertDeliveries cancels queued deliveries whose rule is
// disabled or deleted and that are not in flight: the retry of a send that was
// in flight when the rule was disabled, and one reclaimed after its worker
// died mid-send. Claiming runs it first, so such a delivery is never sent. It
// skips rows other statements hold rather than wait, so claimers cannot
// deadlock; the next claim takes them.
func (s *Store) cancelUnsendableAlertDeliveries(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_deliveries
		SET `+cancelledAlertDeliverySQL+`
		WHERE id IN (
			SELECT d.id FROM alert_deliveries d
			WHERE d.organization_id = $1 AND d.status = 'queued'
				AND NOT (d.dispatching_at IS NOT NULL AND d.lease_until > $2)
				AND NOT EXISTS (SELECT 1 FROM alert_rules r WHERE r.id = d.alert_rule_id AND r.enabled AND r.deleted_at IS NULL)
			FOR UPDATE SKIP LOCKED
		)
	`, s.organizationID, now)
	return err
}

const cancelledAlertDeliverySQL = `status = 'cancelled', claimed_by = NULL, lease_until = NULL, next_attempt_at = NULL, dispatching_at = NULL`

func (s *Store) ListAlertDeliveries(ctx context.Context, queries ...control.AlertDeliveryQuery) ([]control.AlertDelivery, error) {
	query := first(queries)
	sqlQuery := `
		SELECT d.id, COALESCE(d.application_id, ''), CASE WHEN r.deleted_at IS NULL THEN d.alert_rule_id ELSE '' END,
			d.alert_rule_name, d.event_id, d.event_type, d.severity, d.target, d.status,
			GREATEST(d.attempts, d.attempt_count), d.last_error, d.created_at, d.delivered_at,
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

// ClaimAlertDeliveries runs TX 1 of alert delivery: claims up to limit queued
// deliveries whose retry timer and previous worker lease have expired using
// FOR UPDATE SKIP LOCKED and commits the lease before HTTP I/O begins.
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
	now := s.now().UTC()
	leaseUntil := now.Add(leaseTTL)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if err := s.cancelUnsendableAlertDeliveries(ctx, tx, now); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		WITH candidates AS (
			SELECT id
			FROM alert_deliveries
			WHERE organization_id = $1
				AND status = 'queued'
				AND (next_attempt_at IS NULL OR next_attempt_at <= $2)
				AND (lease_until IS NULL OR lease_until <= $2)
			ORDER BY created_at ASC, id ASC
			LIMIT $3
			FOR UPDATE SKIP LOCKED
		)
		UPDATE alert_deliveries AS d
		SET claimed_by = $4,
			lease_until = $5,
			dispatching_at = NULL
		FROM candidates
		WHERE d.id = candidates.id
		RETURNING d.id, COALESCE(d.application_id, ''), d.alert_rule_id, d.alert_rule_name, d.event_id, d.event_type, d.severity,
			d.target, d.status, GREATEST(d.attempts, d.attempt_count), d.last_error, d.created_at, d.delivered_at,
			COALESCE(d.claimed_by, ''), d.lease_until, d.next_attempt_at
	`, s.organizationID, now, limit, workerID, leaseUntil)
	if err != nil {
		return nil, err
	}
	deliveries := make([]control.AlertDelivery, 0, limit)
	for rows.Next() {
		delivery, err := scanAlertDeliveryWithLease(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		deliveries = append(deliveries, delivery)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return deliveries, nil
}

// BeginAlertDispatch marks a claimed delivery as sending in one statement, so
// it either wins against a concurrent cancellation (which then skips the row) or
// loses to it (and this matches nothing). No transaction spans the HTTP send.
func (s *Store) BeginAlertDispatch(ctx context.Context, workerID string, deliveryID string) error {
	now := s.now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE alert_deliveries
		SET dispatching_at = $4
		WHERE id = $1
			AND organization_id = $2
			AND status = 'queued'
			AND claimed_by = $3
			AND lease_until > $4
			AND dispatching_at IS NULL
	`, deliveryID, s.organizationID, strings.TrimSpace(workerID), now)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return control.ErrLeaseLost
	}
	return nil
}

// CompleteAlertDelivery runs TX 2 of alert delivery: updates a claimed row to
// delivered, failed, or queued (for retry backoff) only if still owned by workerID.
func (s *Store) CompleteAlertDelivery(ctx context.Context, workerID string, deliveryID string, status string, lastError string, deliveredAt *time.Time, nextAttemptAt *time.Time) (control.AlertDelivery, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return control.AlertDelivery{}, fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	if status != "delivered" && status != "failed" && status != "queued" {
		return control.AlertDelivery{}, fmt.Errorf("%w: alert delivery status is not supported", control.ErrInvalid)
	}
	var deliveredValue any
	if deliveredAt != nil {
		deliveredValue = deliveredAt.UTC()
	}
	var nextAttemptValue any
	if status == "queued" && nextAttemptAt != nil {
		nextAttemptValue = nextAttemptAt.UTC()
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AlertDelivery{}, err
	}
	defer rollback(tx)
	row := tx.QueryRowContext(ctx, `
		UPDATE alert_deliveries
		SET status = $4,
			attempts = GREATEST(attempts, attempt_count) + 1,
			attempt_count = GREATEST(attempts, attempt_count) + 1,
			last_error = $5,
			delivered_at = $6,
			next_attempt_at = $7,
			claimed_by = NULL,
			lease_until = NULL,
			dispatching_at = NULL
		WHERE id = $1
			AND organization_id = $2
			AND status = 'queued'
			AND claimed_by = $3
			AND lease_until > $8
		RETURNING id, COALESCE(application_id, ''), alert_rule_id, alert_rule_name, event_id, event_type, severity,
			target, status, GREATEST(attempts, attempt_count), last_error, created_at, delivered_at,
			COALESCE(claimed_by, ''), lease_until, next_attempt_at
	`, deliveryID, s.organizationID, workerID, status, strings.TrimSpace(lastError), deliveredValue, nextAttemptValue, now)
	delivery, err := scanAlertDeliveryWithLease(row)
	if errors.Is(err, sql.ErrNoRows) {
		var exists int
		existsErr := tx.QueryRowContext(ctx, `
			SELECT 1 FROM alert_deliveries WHERE id = $1 AND organization_id = $2
		`, deliveryID, s.organizationID).Scan(&exists)
		if existsErr == nil {
			return control.AlertDelivery{}, control.ErrLeaseLost
		}
		if errors.Is(existsErr, sql.ErrNoRows) {
			return control.AlertDelivery{}, control.ErrNotFound
		}
		return control.AlertDelivery{}, existsErr
	}
	if err != nil {
		return control.AlertDelivery{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AlertDelivery{}, err
	}
	return delivery, nil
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

func (s *Store) listEnabledAlertRulesForEvent(ctx context.Context, q queryer, eventType string, applicationID string) ([]control.AlertRule, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, target, created_at, updated_at, activation
		FROM alert_rules
		WHERE organization_id = $1
			AND enabled = true
			AND deleted_at IS NULL
			AND event_type = $2
			AND (application_id IS NULL OR application_id = $3)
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
			&rule.Condition, &rule.Target, &rule.CreatedAt, &rule.UpdatedAt, &rule.Activation); err != nil {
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
		&rule.Condition, &rule.Target, &rule.CreatedAt, &rule.UpdatedAt, &status, &at)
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
