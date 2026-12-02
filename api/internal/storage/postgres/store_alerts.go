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

func (s *Store) ListAlertRules(ctx context.Context, queries ...control.AlertRuleQuery) ([]control.AlertRule, error) {
	query := first(queries)
	sqlQuery := `
		SELECT id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, target, created_at, updated_at
		FROM alert_rules
		WHERE organization_id = $1
	`
	filters, args := query.Scope.PostgreSQL("application_id", nil, []any{s.organizationID})
	if len(filters) > 0 {
		sqlQuery += " AND " + filters[0]
	}
	if query.ApplicationID != "" {
		args = append(args, strings.TrimSpace(query.ApplicationID))
		sqlQuery += fmt.Sprintf(" AND (application_id IS NULL OR application_id = $%d)", len(args))
	}
	sqlQuery += " ORDER BY name"
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []control.AlertRule
	for rows.Next() {
		rule, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (s *Store) CreateAlertRule(ctx context.Context, actorID string, input control.AlertRule) (control.AlertRule, error) {
	rule, err := control.PrepareAlertRule(input, s.now().UTC())
	if err != nil {
		return control.AlertRule{}, err
	}
	rule.ID = control.NewID("alr")
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AlertRule{}, err
	}
	defer rollback(tx)
	if err := s.requireApplication(ctx, tx, rule.ApplicationID); err != nil {
		return control.AlertRule{}, err
	}

	row := tx.QueryRowContext(ctx, `
		INSERT INTO alert_rules (
			id, organization_id, application_id, name, description, enabled, event_type, severity,
			condition, target, created_by, created_at, updated_at
		)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, NULLIF($11, ''), $12, $13)
		RETURNING id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, target, created_at, updated_at
	`, rule.ID, s.organizationID, rule.ApplicationID, rule.Name, rule.Description, rule.Enabled, rule.EventType, rule.Severity, rule.Condition, rule.Target, actorID, rule.CreatedAt.UTC(), rule.UpdatedAt.UTC())
	created, err := scanAlertRule(row)
	if err != nil {
		return control.AlertRule{}, err
	}
	if err := s.audit(ctx, tx, actorID, "alert_rule.create", created.ID, map[string]any{"name": created.Name, "severity": created.Severity}); err != nil {
		return control.AlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AlertRule{}, err
	}
	return created, nil
}

func (s *Store) UpdateAlertRule(ctx context.Context, actorID string, alertRuleID string, input control.AlertRule) (control.AlertRule, error) {
	rule, err := control.PrepareAlertRule(input, s.now().UTC())
	if err != nil {
		return control.AlertRule{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.AlertRule{}, err
	}
	defer rollback(tx)
	if err := s.requireApplication(ctx, tx, rule.ApplicationID); err != nil {
		return control.AlertRule{}, err
	}

	if scope := tenancy.FromContext(ctx); scope != nil {
		var previous string
		err := tx.QueryRowContext(ctx, `SELECT coalesce(application_id,'') FROM alert_rules WHERE id=$1 AND organization_id=$2 FOR UPDATE`, alertRuleID, s.organizationID).Scan(&previous)
		if errors.Is(err, sql.ErrNoRows) {
			return control.AlertRule{}, control.ErrNotFound
		}
		if err != nil {
			return control.AlertRule{}, err
		}
		if !scope.Allows(previous) || !scope.Allows(rule.ApplicationID) {
			return control.AlertRule{}, control.ErrForbidden
		}
	}
	row := tx.QueryRowContext(ctx, `
		UPDATE alert_rules
		SET application_id = NULLIF($3, ''), name = $4, description = $5, enabled = $6, event_type = $7,
			severity = $8, condition = $9, target = $10, updated_at = $11
		WHERE id = $1 AND organization_id = $2
		RETURNING id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, target, created_at, updated_at
	`, alertRuleID, s.organizationID, rule.ApplicationID, rule.Name, rule.Description, rule.Enabled, rule.EventType, rule.Severity, rule.Condition, rule.Target, rule.UpdatedAt.UTC())
	updated, err := scanAlertRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.AlertRule{}, control.ErrNotFound
	}
	if err != nil {
		return control.AlertRule{}, err
	}
	if err := s.audit(ctx, tx, actorID, "alert_rule.update", alertRuleID, map[string]any{"name": updated.Name, "enabled": updated.Enabled}); err != nil {
		return control.AlertRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return control.AlertRule{}, err
	}
	return updated, nil
}

func (s *Store) ListAlertDeliveries(ctx context.Context, queries ...control.AlertDeliveryQuery) ([]control.AlertDelivery, error) {
	query := first(queries)
	sqlQuery := `
		SELECT id, COALESCE(application_id, ''), alert_rule_id, alert_rule_name, event_id, event_type, severity,
			target, status, attempts, last_error, created_at, delivered_at
		FROM alert_deliveries
		WHERE organization_id = $1
	`
	filters, args := query.Scope.PostgreSQL("application_id", nil, []any{s.organizationID})
	if len(filters) > 0 {
		sqlQuery += " AND " + filters[0]
	}
	if query.ApplicationID != "" {
		args = append(args, strings.TrimSpace(query.ApplicationID))
		sqlQuery += fmt.Sprintf(" AND application_id = $%d", len(args))
	}
	sqlQuery += " ORDER BY created_at DESC LIMIT 500"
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

func (s *Store) ListQueuedAlertDeliveries(ctx context.Context, limit int) ([]control.AlertDelivery, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, COALESCE(application_id, ''), alert_rule_id, alert_rule_name, event_id, event_type, severity,
			target, status, GREATEST(attempts, attempt_count), last_error, created_at, delivered_at
		FROM alert_deliveries
		WHERE organization_id = $1
			AND status = 'queued'
			AND (next_attempt_at IS NULL OR next_attempt_at <= $2)
		ORDER BY created_at ASC, id ASC
		LIMIT $3
	`, s.organizationID, s.now().UTC(), limit)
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
			lease_until = $5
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
			lease_until = NULL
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

func (s *Store) RecordAlertDeliveryAttempt(ctx context.Context, deliveryID string, status string, lastError string, deliveredAt *time.Time) (control.AlertDelivery, error) {
	if status != "delivered" && status != "failed" {
		return control.AlertDelivery{}, fmt.Errorf("%w: alert delivery status is not supported", control.ErrInvalid)
	}
	var deliveredValue any
	if deliveredAt != nil {
		deliveredValue = deliveredAt.UTC()
	}
	row := s.db.QueryRowContext(ctx, `
		UPDATE alert_deliveries
		SET status = $3,
			attempts = GREATEST(attempts, attempt_count) + 1,
			attempt_count = GREATEST(attempts, attempt_count) + 1,
			last_error = $4,
			delivered_at = $5,
			claimed_by = NULL,
			lease_until = NULL,
			next_attempt_at = NULL
		WHERE id = $1 AND organization_id = $2
		RETURNING id, COALESCE(application_id, ''), alert_rule_id, alert_rule_name, event_id, event_type, severity,
			target, status, GREATEST(attempts, attempt_count), last_error, created_at, delivered_at
	`, deliveryID, s.organizationID, status, strings.TrimSpace(lastError), deliveredValue)
	delivery, err := scanAlertDelivery(row)
	if errors.Is(err, sql.ErrNoRows) {
		return control.AlertDelivery{}, control.ErrNotFound
	}
	return delivery, err
}

func (s *Store) listEnabledAlertRulesForEvent(ctx context.Context, q queryer, eventType string, applicationID string) ([]control.AlertRule, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, COALESCE(application_id, ''), name, description, enabled, event_type, severity, condition, target, created_at, updated_at
		FROM alert_rules
		WHERE organization_id = $1
			AND enabled = true
			AND event_type = $2
			AND (application_id IS NULL OR application_id = $3)
		ORDER BY name
	`, s.organizationID, eventType, strings.TrimSpace(applicationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []control.AlertRule
	for rows.Next() {
		rule, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func scanAlertRule(row interface {
	Scan(...any) error
}) (control.AlertRule, error) {
	var rule control.AlertRule
	err := row.Scan(
		&rule.ID,
		&rule.ApplicationID,
		&rule.Name,
		&rule.Description,
		&rule.Enabled,
		&rule.EventType,
		&rule.Severity,
		&rule.Condition,
		&rule.Target,
		&rule.CreatedAt,
		&rule.UpdatedAt,
	)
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
