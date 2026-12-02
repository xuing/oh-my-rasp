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

func (s *Store) IngestEvent(ctx context.Context, event control.SecurityEvent) (control.SecurityEvent, error) {
	if event.Type == "" {
		return control.SecurityEvent{}, fmt.Errorf("%w: event type is required", control.ErrInvalid)
	}
	now := s.now().UTC()
	event.ID = control.NewID("evt")
	if event.OccurredAt.IsZero() {
		event.OccurredAt = now
	}
	attrs, err := json.Marshal(emptyMap(event.Attributes))
	if err != nil {
		return control.SecurityEvent{}, err
	}
	var inlineClaimToken string
	var claimedBy any
	var leaseUntil any
	if s.analytics != nil {
		inlineClaimToken = control.NewID("inline")
		claimedBy = inlineClaimToken
		leaseUntil = now.Add(60 * time.Second)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.SecurityEvent{}, err
	}
	defer rollback(tx)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO event_ingest_outbox (
			id, type, application_id, environment_id, agent_id, policy_id, policy_version,
			hook, algorithm, severity, message, attributes, occurred_at, ingested_at, claimed_by, lease_until
		)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, $9, $10, $11, $12::jsonb, $13, $14, $15, $16)
	`, event.ID, event.Type, event.ApplicationID, event.EnvironmentID, event.AgentID, event.PolicyID, event.PolicyVersion, event.Hook, event.Algorithm, event.Severity, event.Message, string(attrs), event.OccurredAt.UTC(), now, claimedBy, leaseUntil); err != nil {
		return control.SecurityEvent{}, mapConstraintError(err)
	}
	rules, err := s.listEnabledAlertRulesForEvent(ctx, tx, event.Type, event.ApplicationID)
	if err != nil {
		return control.SecurityEvent{}, err
	}
	for _, rule := range rules {
		if !control.MatchAlertRule(rule, event) {
			continue
		}
		delivery := control.NewAlertDelivery(rule, event, now)
		delivery.ID = control.NewID("adl")
		var deliveredAt any
		if delivery.DeliveredAt != nil {
			deliveredAt = delivery.DeliveredAt.UTC()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_deliveries (
				id, organization_id, application_id, alert_rule_id, alert_rule_name, event_id, event_type,
				severity, target, status, attempts, last_error, created_at, delivered_at
			)
			VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (alert_rule_id, event_id) DO NOTHING
			`, delivery.ID, s.organizationID, delivery.ApplicationID, delivery.AlertRuleID, delivery.AlertRuleName, delivery.EventID, delivery.EventType, delivery.Severity, delivery.Target, delivery.Status, delivery.Attempts, delivery.LastError, delivery.CreatedAt.UTC(), deliveredAt); err != nil {
			return control.SecurityEvent{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return control.SecurityEvent{}, err
	}
	if s.analytics != nil {
		if err := s.analytics.IngestEvent(ctx, event); err == nil {
			_ = s.CompleteEventOutboxDelivery(ctx, inlineClaimToken, []string{event.ID})
		} else {
			_ = s.ReleaseEventOutboxLease(ctx, inlineClaimToken, []string{event.ID})
		}
	}
	return event, nil
}

// IngestEventsBatch inserts a batch of events into event_ingest_outbox in one
// transaction using ON CONFLICT (id) DO NOTHING RETURNING id, evaluating
// alert_rules strictly for newly inserted IDs so retries never fire duplicate
// alerts.
func (s *Store) IngestEventsBatch(ctx context.Context, events []control.SecurityEvent) (control.EventBatchIngestResult, error) {
	if len(events) == 0 {
		return control.EventBatchIngestResult{}, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.EventBatchIngestResult{}, err
	}
	defer rollback(tx)

	now := s.now().UTC()
	var inlineClaimToken string
	var claimedBy any
	var leaseUntil any
	if s.analytics != nil {
		inlineClaimToken = control.NewID("inline")
		claimedBy = inlineClaimToken
		leaseUntil = now.Add(60 * time.Second)
	}
	var result control.EventBatchIngestResult
	inserted := make([]control.SecurityEvent, 0, len(events))
	for _, event := range events {
		event.ID = control.ScopedBatchEventID(event.ApplicationID, event.EnvironmentID, event.AgentID, event.ID)
		if event.ID == "" {
			event.ID = control.NewID("evt")
		}
		if event.OccurredAt.IsZero() {
			event.OccurredAt = now
		}
		attrs, err := json.Marshal(emptyMap(event.Attributes))
		if err != nil {
			return control.EventBatchIngestResult{}, err
		}
		var insertedID string
		err = tx.QueryRowContext(ctx, `
			INSERT INTO event_ingest_outbox (
				id, type, application_id, environment_id, agent_id, policy_id, policy_version,
				hook, algorithm, severity, message, attributes, occurred_at, ingested_at, claimed_by, lease_until
			)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, $9, $10, $11, $12::jsonb, $13, $14, $15, $16)
			ON CONFLICT (id) DO NOTHING
			RETURNING id
		`, event.ID, event.Type, event.ApplicationID, event.EnvironmentID, event.AgentID, event.PolicyID, event.PolicyVersion, event.Hook, event.Algorithm, event.Severity, event.Message, string(attrs), event.OccurredAt.UTC(), now, claimedBy, leaseUntil).Scan(&insertedID)
		if errors.Is(err, sql.ErrNoRows) {
			result.Deduplicated++
			continue
		}
		if err != nil {
			return control.EventBatchIngestResult{}, mapConstraintError(err)
		}
		result.Accepted++
		inserted = append(inserted, event)
	}

	// Evaluate alert_rules strictly for newly inserted events, caching rules per (type, application_id).
	type ruleKey struct {
		eventType     string
		applicationID string
	}
	rulesCache := make(map[ruleKey][]control.AlertRule)
	for _, event := range inserted {
		key := ruleKey{eventType: event.Type, applicationID: event.ApplicationID}
		rules, ok := rulesCache[key]
		if !ok {
			rules, err = s.listEnabledAlertRulesForEvent(ctx, tx, event.Type, event.ApplicationID)
			if err != nil {
				return control.EventBatchIngestResult{}, err
			}
			rulesCache[key] = rules
		}
		for _, rule := range rules {
			if !control.MatchAlertRule(rule, event) {
				continue
			}
			delivery := control.NewAlertDelivery(rule, event, now)
			delivery.ID = control.NewID("adl")
			var deliveredAt any
			if delivery.DeliveredAt != nil {
				deliveredAt = delivery.DeliveredAt.UTC()
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO alert_deliveries (
					id, organization_id, application_id, alert_rule_id, alert_rule_name, event_id, event_type,
					severity, target, status, attempts, last_error, created_at, delivered_at
				)
				VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
				ON CONFLICT (alert_rule_id, event_id) DO NOTHING
			`, delivery.ID, s.organizationID, delivery.ApplicationID, delivery.AlertRuleID, delivery.AlertRuleName, delivery.EventID, delivery.EventType, delivery.Severity, delivery.Target, delivery.Status, delivery.Attempts, delivery.LastError, delivery.CreatedAt.UTC(), deliveredAt); err != nil {
				return control.EventBatchIngestResult{}, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return control.EventBatchIngestResult{}, err
	}

	if s.analytics != nil && len(inserted) > 0 {
		insertedIDs := make([]string, len(inserted))
		for i, ev := range inserted {
			insertedIDs[i] = ev.ID
		}
		if batcher, ok := s.analytics.(BatchEventAnalytics); ok {
			if err := batcher.IngestEvents(ctx, inserted); err == nil {
				_ = s.CompleteEventOutboxDelivery(ctx, inlineClaimToken, insertedIDs)
			} else {
				_ = s.ReleaseEventOutboxLease(ctx, inlineClaimToken, insertedIDs)
			}
		} else {
			deliveredIDs := make([]string, 0, len(inserted))
			var failedIDs []string
			for i, ev := range inserted {
				if err := s.analytics.IngestEvent(ctx, ev); err != nil {
					failedIDs = insertedIDs[i:]
					break
				}
				deliveredIDs = append(deliveredIDs, ev.ID)
			}
			if len(deliveredIDs) > 0 {
				_ = s.CompleteEventOutboxDelivery(ctx, inlineClaimToken, deliveredIDs)
			}
			if len(failedIDs) > 0 {
				_ = s.ReleaseEventOutboxLease(ctx, inlineClaimToken, failedIDs)
			}
		}
	}
	return result, nil
}

// DrainEventOutbox replays events that were persisted to the outbox but never
// delivered to ClickHouse (best-effort inline delivery failed at ingest time).
// Each successfully replayed event is stamped delivered so it is not retried.
// It backs the EventOutboxWorker and closes the analytics data-loss gap left by
// migration 018's unused idx_event_ingest_outbox_delivery partial index.
func (s *Store) DrainEventOutbox(ctx context.Context, limit int) (int, error) {
	return s.DrainEventOutboxWithLease(ctx, control.NewID("outbox"), limit, 60*time.Second)
}

// DrainEventOutboxWithLease uses two-phase lease claiming so multiple API
// replicas can drain event_ingest_outbox concurrently without duplicating work
// or holding a Postgres transaction open during ClickHouse I/O.
func (s *Store) DrainEventOutboxWithLease(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	if s.analytics == nil {
		return 0, nil
	}
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		workerID = control.NewID("outbox")
	}
	events, err := s.ClaimEventOutbox(ctx, workerID, limit, leaseTTL)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	if batcher, ok := s.analytics.(BatchEventAnalytics); ok {
		allIDs := make([]string, len(events))
		for i, event := range events {
			allIDs[i] = event.ID
		}
		if err := batcher.IngestEvents(ctx, events); err != nil {
			_ = s.ReleaseEventOutboxLease(ctx, workerID, allIDs)
			return 0, err
		}
		if err := s.CompleteEventOutboxDelivery(ctx, workerID, allIDs); err != nil {
			return 0, err
		}
		return len(allIDs), nil
	}
	deliveredIDs := make([]string, 0, len(events))
	for i, event := range events {
		if err := s.analytics.IngestEvent(ctx, event); err != nil {
			if len(deliveredIDs) > 0 {
				_ = s.CompleteEventOutboxDelivery(ctx, workerID, deliveredIDs)
			}
			remainingIDs := make([]string, 0, len(events)-i)
			for _, rem := range events[i:] {
				remainingIDs = append(remainingIDs, rem.ID)
			}
			_ = s.ReleaseEventOutboxLease(ctx, workerID, remainingIDs)
			return len(deliveredIDs), err
		}
		deliveredIDs = append(deliveredIDs, event.ID)
	}
	if err := s.CompleteEventOutboxDelivery(ctx, workerID, deliveredIDs); err != nil {
		return 0, err
	}
	return len(deliveredIDs), nil
}

// ClaimEventOutbox runs TX 1 of outbox draining: claims up to limit undelivered
// rows whose lease is empty or expired using FOR UPDATE SKIP LOCKED and commits
// the lease before any ClickHouse I/O takes place.
func (s *Store) ClaimEventOutbox(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) ([]control.SecurityEvent, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return nil, fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	if limit <= 0 {
		limit = 100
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
			FROM event_ingest_outbox
			WHERE delivered_to_clickhouse_at IS NULL
				AND (lease_until IS NULL OR lease_until <= $1)
			ORDER BY ingested_at ASC, id ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE event_ingest_outbox AS e
		SET claimed_by = $3,
			lease_until = $4
		FROM candidates
		WHERE e.id = candidates.id
		RETURNING e.id, e.type, e.application_id, e.environment_id, e.agent_id, COALESCE(e.policy_id, ''), e.policy_version,
			e.hook, e.algorithm, e.severity, e.message, e.attributes::text, e.occurred_at, e.deleted_at, COALESCE(e.deleted_by, '')
	`, now, limit, workerID, leaseUntil)
	if err != nil {
		return nil, err
	}
	events := make([]control.SecurityEvent, 0, limit)
	for rows.Next() {
		event, err := scanEventRows(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		events = append(events, event)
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
	return events, nil
}

// CompleteEventOutboxDelivery runs TX 2 of outbox draining: marks claimed events
// delivered to ClickHouse and clears their worker lease only when workerID
// still owns every row in eventIDs; otherwise returns control.ErrLeaseLost.
func (s *Store) CompleteEventOutboxDelivery(ctx context.Context, workerID string, eventIDs []string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	args := make([]any, 0, len(eventIDs)+2)
	args = append(args, s.now().UTC(), workerID)
	for _, id := range eventIDs {
		args = append(args, id)
	}
	query := fmt.Sprintf(`
		UPDATE event_ingest_outbox
		SET delivered_to_clickhouse_at = $1,
			claimed_by = NULL,
			lease_until = NULL
		WHERE id IN (%s)
			AND delivered_to_clickhouse_at IS NULL
			AND claimed_by = $2
	`, sqlPlaceholders(3, len(eventIDs)))
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != int64(len(eventIDs)) {
		return control.ErrLeaseLost
	}
	return tx.Commit()
}

// ReleaseEventOutboxLease clears leases held by workerID on undelivered events
// after a transient analytics failure so the next tick can retry promptly.
func (s *Store) ReleaseEventOutboxLease(ctx context.Context, workerID string, eventIDs []string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	args := make([]any, 0, len(eventIDs)+1)
	args = append(args, strings.TrimSpace(workerID))
	for _, id := range eventIDs {
		args = append(args, id)
	}
	query := fmt.Sprintf(`
		UPDATE event_ingest_outbox
		SET claimed_by = NULL,
			lease_until = NULL
		WHERE id IN (%s)
			AND delivered_to_clickhouse_at IS NULL
			AND claimed_by = $1
	`, sqlPlaceholders(2, len(eventIDs)))
	_, err := s.db.ExecContext(ctx, query, args...)
	return err
}

// UndeliveredEventOutboxCount returns the number of events still awaiting
// delivery to ClickHouse analytics, exposed as a /metrics backlog gauge.
func (s *Store) UndeliveredEventOutboxCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM event_ingest_outbox WHERE delivered_to_clickhouse_at IS NULL
	`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

const (
	maxSoftDeletedExcludeIDs    = 2000
	maxSoftDeletePaginationHops = 10
)

func (s *Store) ListEvents(ctx context.Context, query control.SecurityEventQuery) ([]control.SecurityEvent, error) {
	query = control.NormalizeSecurityEventQuery(query)
	if s.analytics != nil && !query.DeletedOnly {
		events, err := s.listEventsFromAnalytics(ctx, query)
		if err == nil {
			return events, nil
		}
	}
	return s.listEventsFromPostgres(ctx, query)
}

func (s *Store) listEventsFromAnalytics(ctx context.Context, query control.SecurityEventQuery) ([]control.SecurityEvent, error) {
	if query.IncludeDeleted {
		return s.analytics.ListEvents(ctx, query)
	}
	targetLimit := query.Limit
	if targetLimit <= 0 {
		targetLimit = 100
	}
	deletedIDs, truncated, err := s.listSoftDeletedEventIDs(ctx, query, maxSoftDeletedExcludeIDs)
	if err != nil {
		return nil, err
	}
	pageQuery := query
	if !truncated && len(deletedIDs) > 0 {
		pageQuery.ExcludeIDs = append([]string(nil), query.ExcludeIDs...)
		pageQuery.ExcludeIDs = append(pageQuery.ExcludeIDs, deletedIDs...)
	}

	collected := make([]control.SecurityEvent, 0, targetLimit)
	exhausted := false
	for hop := 0; hop < maxSoftDeletePaginationHops; hop++ {
		remaining := targetLimit - len(collected)
		if remaining <= 0 {
			break
		}
		pageQuery.Limit = remaining
		page, err := s.analytics.ListEvents(ctx, pageQuery)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			exhausted = true
			break
		}
		filtered := page
		if len(deletedIDs) > 0 || truncated {
			filtered, err = s.excludeDeletedEvents(ctx, page)
			if err != nil {
				return nil, err
			}
		}
		collected = append(collected, filtered...)
		if len(collected) >= targetLimit {
			break
		}
		if len(page) < remaining {
			exhausted = true
			break
		}
		last := page[len(page)-1]
		pageQuery.CursorOccurredAt = last.OccurredAt
		pageQuery.CursorID = last.ID
	}
	if len(collected) < targetLimit && !exhausted {
		return s.listEventsFromPostgres(ctx, query)
	}
	if len(collected) > targetLimit {
		collected = collected[:targetLimit]
	}
	return collected, nil
}

func (s *Store) listSoftDeletedEventIDs(ctx context.Context, query control.SecurityEventQuery, capLimit int) ([]string, bool, error) {
	sqlQuery := `SELECT id FROM event_ingest_outbox`
	args := []any{}
	where := []string{"deleted_at IS NOT NULL"}
	addFilter := func(column string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if query.Type != "" {
		addFilter("type", query.Type)
	}
	if query.ApplicationID != "" {
		addFilter("application_id", query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		addFilter("environment_id", query.EnvironmentID)
	}
	if query.AgentID != "" {
		addFilter("agent_id", query.AgentID)
	}
	if query.PolicyID != "" {
		addFilter("policy_id", query.PolicyID)
	}
	if query.Severity != "" {
		addFilter("severity", query.Severity)
	}
	if query.Hook != "" {
		addFilter("hook", query.Hook)
	}
	if !query.OccurredAfter.IsZero() {
		args = append(args, query.OccurredAfter.UTC())
		where = append(where, fmt.Sprintf("occurred_at >= $%d", len(args)))
	}
	if !query.OccurredBefore.IsZero() {
		args = append(args, query.OccurredBefore.UTC())
		where = append(where, fmt.Sprintf("occurred_at <= $%d", len(args)))
	}
	sqlQuery += ` WHERE ` + strings.Join(where, " AND ")
	args = append(args, capLimit+1)
	sqlQuery += fmt.Sprintf(` ORDER BY occurred_at DESC, id DESC LIMIT $%d`, len(args))
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(ids) > capLimit {
		return ids[:capLimit], true, nil
	}
	return ids, false, nil
}

// EventFreshness returns the newest non-deleted event timestamp per event type
// via a single aggregate query instead of scanning full event payloads.
func (s *Store) EventFreshness(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT type, MAX(occurred_at)
		FROM event_ingest_outbox
		WHERE deleted_at IS NULL AND type <> ''
		GROUP BY type
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := make(map[string]time.Time)
	for rows.Next() {
		var eventType string
		var occurredAt sql.NullTime
		if err := rows.Scan(&eventType, &occurredAt); err != nil {
			return nil, err
		}
		if eventType != "" && occurredAt.Valid {
			latest[eventType] = occurredAt.Time
		}
	}
	return latest, rows.Err()
}

func (s *Store) listEventsFromPostgres(ctx context.Context, query control.SecurityEventQuery) ([]control.SecurityEvent, error) {
	sqlQuery := `
		SELECT id, type, application_id, environment_id, agent_id, COALESCE(policy_id, ''), policy_version,
			hook, algorithm, severity, message, attributes::text, occurred_at, deleted_at, COALESCE(deleted_by, '')
		FROM event_ingest_outbox
	`
	args := []any{}
	where := []string{}
	addFilter := func(column string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if query.Type != "" {
		addFilter("type", query.Type)
	}
	if query.ApplicationID != "" {
		addFilter("application_id", query.ApplicationID)
	}
	if query.EnvironmentID != "" {
		addFilter("environment_id", query.EnvironmentID)
	}
	if query.AgentID != "" {
		addFilter("agent_id", query.AgentID)
	}
	if query.PolicyID != "" {
		addFilter("policy_id", query.PolicyID)
	}
	if query.Severity != "" {
		addFilter("severity", query.Severity)
	}
	if query.Hook != "" {
		addFilter("hook", query.Hook)
	}
	if !query.OccurredAfter.IsZero() {
		args = append(args, query.OccurredAfter.UTC())
		where = append(where, fmt.Sprintf("occurred_at >= $%d", len(args)))
	}
	if !query.OccurredBefore.IsZero() {
		args = append(args, query.OccurredBefore.UTC())
		where = append(where, fmt.Sprintf("occurred_at <= $%d", len(args)))
	}
	if len(query.ExcludeIDs) > 0 {
		start := len(args) + 1
		for _, id := range query.ExcludeIDs {
			args = append(args, id)
		}
		where = append(where, fmt.Sprintf("id NOT IN (%s)", sqlPlaceholders(start, len(query.ExcludeIDs))))
	}
	if !query.CursorOccurredAt.IsZero() {
		cursorAt := query.CursorOccurredAt.UTC()
		if query.CursorID != "" {
			tIdx := len(args) + 1
			idIdx := len(args) + 2
			args = append(args, cursorAt, query.CursorID)
			where = append(where, fmt.Sprintf("(occurred_at < $%d OR (occurred_at = $%d AND id < $%d))", tIdx, tIdx, idIdx))
		} else {
			args = append(args, cursorAt)
			where = append(where, fmt.Sprintf("occurred_at < $%d", len(args)))
		}
	}
	if query.DeletedOnly {
		where = append(where, "deleted_at IS NOT NULL")
	} else if !query.IncludeDeleted {
		where = append(where, "deleted_at IS NULL")
	}
	if len(where) > 0 {
		sqlQuery += ` WHERE ` + strings.Join(where, " AND ")
	}
	args = append(args, query.Limit)
	sqlQuery += fmt.Sprintf(` ORDER BY occurred_at DESC, id DESC LIMIT $%d`, len(args))
	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []control.SecurityEvent
	for rows.Next() {
		event, err := scanEventRows(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *Store) SoftDeleteEvents(ctx context.Context, actorID string, request control.EventRecycleBinRequest) (control.EventRecycleBinReport, error) {
	ids, err := control.NormalizeEventRecycleBinIDs(request.IDs)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	defer rollback(tx)
	changed, err := updateEventRecycleBinRows(ctx, tx, ids, `
		UPDATE event_ingest_outbox
		SET deleted_at = $1, deleted_by = $2
		WHERE id IN (%s) AND deleted_at IS NULL
		RETURNING id
	`, s.now().UTC(), actorID)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	if len(changed) > 0 {
		if err := s.audit(ctx, tx, actorID, "event.recycle.delete", "events", map[string]any{"ids": changed, "count": len(changed)}); err != nil {
			return control.EventRecycleBinReport{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return control.EventRecycleBinReport{}, err
	}
	return control.EventRecycleBinReport{IDs: changed, Count: len(changed)}, nil
}

func (s *Store) RestoreDeletedEvents(ctx context.Context, actorID string, request control.EventRecycleBinRequest) (control.EventRecycleBinReport, error) {
	ids, err := control.NormalizeEventRecycleBinIDs(request.IDs)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	defer rollback(tx)
	changed, err := updateEventRecycleBinRows(ctx, tx, ids, `
		UPDATE event_ingest_outbox
		SET deleted_at = NULL, deleted_by = NULL
		WHERE id IN (%s) AND deleted_at IS NOT NULL
		RETURNING id
	`)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	if len(changed) > 0 {
		if err := s.audit(ctx, tx, actorID, "event.recycle.restore", "events", map[string]any{"ids": changed, "count": len(changed)}); err != nil {
			return control.EventRecycleBinReport{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return control.EventRecycleBinReport{}, err
	}
	return control.EventRecycleBinReport{IDs: changed, Count: len(changed)}, nil
}

func (s *Store) PurgeDeletedEvents(ctx context.Context, actorID string, request control.EventRecycleBinRequest) (control.EventRecycleBinReport, error) {
	ids, err := control.NormalizeEventRecycleBinIDs(request.IDs)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	defer rollback(tx)
	changed, err := updateEventRecycleBinRows(ctx, tx, ids, `
		DELETE FROM event_ingest_outbox
		WHERE id IN (%s) AND deleted_at IS NOT NULL
		RETURNING id
	`)
	if err != nil {
		return control.EventRecycleBinReport{}, err
	}
	if len(changed) > 0 {
		if err := s.audit(ctx, tx, actorID, "event.recycle.purge", "events", map[string]any{"ids": changed, "count": len(changed)}); err != nil {
			return control.EventRecycleBinReport{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return control.EventRecycleBinReport{}, err
	}
	if len(changed) > 0 {
		if analytics, ok := s.analytics.(EventDeletionAnalytics); ok {
			_ = analytics.DeleteEvents(ctx, changed)
		}
	}
	return control.EventRecycleBinReport{IDs: changed, Count: len(changed)}, nil
}

func scanEventRows(rows *sql.Rows) (control.SecurityEvent, error) {
	var event control.SecurityEvent
	var attrs string
	var deletedAt sql.NullTime
	if err := rows.Scan(
		&event.ID,
		&event.Type,
		&event.ApplicationID,
		&event.EnvironmentID,
		&event.AgentID,
		&event.PolicyID,
		&event.PolicyVersion,
		&event.Hook,
		&event.Algorithm,
		&event.Severity,
		&event.Message,
		&attrs,
		&event.OccurredAt,
		&deletedAt,
		&event.DeletedBy,
	); err != nil {
		return control.SecurityEvent{}, err
	}
	if err := json.Unmarshal([]byte(attrs), &event.Attributes); err != nil {
		return control.SecurityEvent{}, err
	}
	if deletedAt.Valid {
		event.DeletedAt = &deletedAt.Time
	}
	return event, nil
}

func (s *Store) excludeDeletedEvents(ctx context.Context, events []control.SecurityEvent) ([]control.SecurityEvent, error) {
	if len(events) == 0 {
		return events, nil
	}
	ids := make([]string, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.ID)
	}
	deleted, err := s.deletedEventIDSet(ctx, ids)
	if err != nil {
		return nil, err
	}
	if len(deleted) == 0 {
		return events, nil
	}
	filtered := make([]control.SecurityEvent, 0, len(events))
	for _, event := range events {
		if !deleted[event.ID] {
			filtered = append(filtered, event)
		}
	}
	return filtered, nil
}

func (s *Store) deletedEventIDSet(ctx context.Context, ids []string) (map[string]bool, error) {
	placeholders := sqlPlaceholders(1, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT id
		FROM event_ingest_outbox
		WHERE deleted_at IS NOT NULL AND id IN (%s)
	`, placeholders), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	deleted := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		deleted[id] = true
	}
	return deleted, rows.Err()
}

func updateEventRecycleBinRows(ctx context.Context, q queryer, ids []string, statement string, prefixArgs ...any) ([]string, error) {
	placeholders := sqlPlaceholders(len(prefixArgs)+1, len(ids))
	args := make([]any, 0, len(prefixArgs)+len(ids))
	args = append(args, prefixArgs...)
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := q.QueryContext(ctx, fmt.Sprintf(statement, placeholders), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	changed := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		changed = append(changed, id)
	}
	return changed, rows.Err()
}

func sqlPlaceholders(start int, count int) string {
	parts := make([]string, count)
	for i := 0; i < count; i++ {
		parts[i] = fmt.Sprintf("$%d", start+i)
	}
	return strings.Join(parts, ", ")
}
