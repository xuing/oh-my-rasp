package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/tenancy"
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
	inlineClaimToken, claimedBy, leaseUntil := s.inlineDeliveryClaim(now)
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
	s.deliverInline(ctx, inlineClaimToken, []control.SecurityEvent{event})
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
	inlineClaimToken, claimedBy, leaseUntil := s.inlineDeliveryClaim(now)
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

	s.deliverInline(ctx, inlineClaimToken, inserted)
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
	delivered, deliverErr := s.deliverToAnalytics(ctx, events, min(leaseTTL, analyticsDeliveryDeadline))
	if err := s.settleDelivery(ctx, workerID, events, delivered); err != nil {
		return 0, err
	}
	return delivered, deliverErr
}

// inlineDeliveryClaim is the lease an ingest takes on the rows it inserts
// when analytics is configured, so it can deliver them itself right after
// commit while the outbox worker leaves them alone.
func (s *Store) inlineDeliveryClaim(now time.Time) (token string, claimedBy any, leaseUntil any) {
	if s.analytics == nil {
		return "", nil, nil
	}
	token = control.NewID("inline")
	return token, token, now.Add(analyticsDeliveryDeadline)
}

// deliverInline hands freshly committed events to analytics under the
// ingest's inline claim; the outbox worker retries whatever does not arrive.
func (s *Store) deliverInline(ctx context.Context, claim string, events []control.SecurityEvent) {
	if s.analytics == nil || len(events) == 0 {
		return
	}
	delivered, _ := s.deliverToAnalytics(ctx, events, analyticsDeliveryDeadline)
	_ = s.settleDelivery(ctx, claim, events, delivered)
}

// deliverToAnalytics inserts events into analytics in order and returns how
// many arrived. The deadline bounds when an insert can still land, which the
// purge horizon relies on.
func (s *Store) deliverToAnalytics(ctx context.Context, events []control.SecurityEvent, deadline time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	if batcher, ok := s.analytics.(BatchEventAnalytics); ok {
		if err := batcher.IngestEvents(ctx, events); err != nil {
			return 0, err
		}
		return len(events), nil
	}
	for i, event := range events {
		if err := s.analytics.IngestEvent(ctx, event); err != nil {
			return i, err
		}
	}
	return len(events), nil
}

// settleDelivery stamps the first delivered events as delivered and frees the
// claim on the rest for a prompt retry.
func (s *Store) settleDelivery(ctx context.Context, workerID string, events []control.SecurityEvent, delivered int) error {
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.ID
	}
	if delivered < len(ids) {
		_ = s.ReleaseEventOutboxLease(ctx, workerID, ids[delivered:])
	}
	return s.CompleteEventOutboxDelivery(ctx, workerID, ids[:delivered])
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
				AND purged_at IS NULL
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
			e.hook, e.algorithm, e.severity, e.message, e.attributes::text, e.occurred_at
	`, now, limit, workerID, leaseUntil)
	if err != nil {
		return nil, err
	}
	events := make([]control.SecurityEvent, 0, limit)
	for rows.Next() {
		event, err := scanOutboxEvent(rows)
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
		SELECT COUNT(*) FROM event_ingest_outbox WHERE delivered_to_clickhouse_at IS NULL AND purged_at IS NULL
	`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// EventFreshness returns the newest non-deleted event timestamp per event type
// via a single aggregate query instead of scanning full event payloads.
func (s *Store) EventFreshness(ctx context.Context) (map[string]time.Time, error) {
	where, args := tenancy.FromContext(ctx).PostgreSQL("application_id", []string{"deleted_at IS NULL", "type <> ''"}, nil)
	rows, err := s.db.QueryContext(ctx, `SELECT type, MAX(occurred_at) FROM event_ingest_outbox WHERE `+strings.Join(where, " AND ")+` GROUP BY type`, args...)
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

// eventSeveritySQL and eventActionSQL read a stored row the way
// control.EventSeverity and control.EventAction read an event, rendered from
// the same alias tables.
var (
	eventSeveritySQL = aliasCaseSQL("lower(btrim(e.severity))", control.EventSeverityAliases)
	eventActionSQL   = aliasCaseSQL("e.attributes->>'action'", control.EventActionAliases)
)

// eventRequestURISQL reads the request URI the way control.EventRequestOf
// does: the daemon's dotted key, else a nested request object, strings only.
const eventRequestURISQL = `COALESCE(
	CASE jsonb_typeof(e.attributes->'request.uri') WHEN 'string' THEN e.attributes->>'request.uri' END,
	CASE jsonb_typeof(e.attributes#>'{request,uri}') WHEN 'string' THEN e.attributes#>>'{request,uri}' END,
	'')`

func aliasCaseSQL(subject string, aliases map[string]string) string {
	var b strings.Builder
	b.WriteString("(CASE " + subject)
	for _, reported := range slices.Sorted(maps.Keys(aliases)) {
		fmt.Fprintf(&b, " WHEN '%s' THEN '%s'", reported, aliases[reported])
	}
	b.WriteString(" ELSE 'unknown' END)")
	return b.String()
}

// eventWhere renders what filter selects within scope as conditions on
// event_ingest_outbox e. Purged rows match nothing.
func eventWhere(scope tenancy.Scope, filter control.EventFilter) ([]string, []any) {
	bin := "e.deleted_at IS NULL"
	if filter.Deleted {
		bin = "e.deleted_at IS NOT NULL"
	}
	where, args := scope.PostgreSQL("e.application_id", []string{"e.purged_at IS NULL", bin}, nil)
	// add appends a condition whose "$?" placeholders all stand for value.
	add := func(condition string, value any) {
		args = append(args, value)
		where = append(where, strings.ReplaceAll(condition, "$?", fmt.Sprintf("$%d", len(args))))
	}
	for _, equal := range []struct{ column, value string }{
		{"e.application_id", filter.ApplicationID}, {"e.environment_id", filter.EnvironmentID},
		{"e.agent_id", filter.AgentID}, {"e.policy_id", filter.PolicyID},
		{"e.hook", filter.Hook}, {"e.algorithm", filter.Algorithm},
	} {
		if equal.value != "" {
			add(equal.column+" = $?", equal.value)
		}
	}
	for _, anyOf := range []struct {
		expression string
		values     []string
	}{{"e.type", filter.Types}, {eventSeveritySQL, filter.Severities}, {eventActionSQL, filter.Actions}} {
		if len(anyOf.values) > 0 {
			add(anyOf.expression+" = ANY($?::text[])", anyOf.values)
		}
	}
	if filter.Search != "" {
		add("(strpos(lower(e.message), lower($?)) > 0 OR strpos(lower("+eventRequestURISQL+"), lower($?)) > 0)", filter.Search)
	}
	if !filter.From.IsZero() {
		add("e.occurred_at >= $?", filter.From)
	}
	if !filter.To.IsZero() {
		add("e.occurred_at < $?", filter.To)
	}
	return where, args
}

// browseEvents selects the rows of events, a query on event_ingest_outbox
// aliased e, with what browsing shows beside each: the user who deleted it and
// the agent that reported it. The joins see only the rows events selected, so
// a page is cut from the browse index before anything is joined to it.
func browseEvents(events string, order string) string {
	return `SELECT e.id, e.type, e.application_id, e.environment_id, e.agent_id, COALESCE(e.policy_id, ''), e.policy_version,
		e.hook, e.algorithm, e.severity, e.message, e.attributes::text, e.occurred_at, e.deleted_at,
		COALESCE(e.deleted_by, ''), COALESCE(u.name, ''), COALESCE(u.email::text, e.deleted_by_email, ''),
		a.id IS NOT NULL, COALESCE(a.hostname, ''), COALESCE(a.alias, '')
	FROM (` + events + `) e
	LEFT JOIN users u ON u.id = e.deleted_by
	LEFT JOIN agents a ON a.id = e.agent_id` + order
}

const eventListOrder = `
	ORDER BY e.occurred_at DESC, e.id COLLATE "C" DESC`

// eventListSQL selects up to limit events after the cursor, newest first;
// the order matches the browse indexes, ids compared byte by byte.
func eventListSQL(scope tenancy.Scope, filter control.EventFilter, after *control.EventCursor, limit int) (string, []any) {
	where, args := eventWhere(scope, filter)
	if after != nil {
		args = append(args, after.OccurredAt, after.ID)
		where = append(where, fmt.Sprintf(`(e.occurred_at, e.id COLLATE "C") < ($%d, $%d)`, len(args)-1, len(args)))
	}
	args = append(args, limit)
	page := `SELECT e.* FROM event_ingest_outbox e
	WHERE ` + strings.Join(where, " AND ") + eventListOrder + fmt.Sprintf(`
	LIMIT $%d`, len(args))
	return browseEvents(page, eventListOrder), args
}

func (s *Store) ListEvents(ctx context.Context, filter control.EventFilter, after *control.EventCursor, limit int) (control.EventPage, error) {
	query, args := eventListSQL(tenancy.FromContext(ctx), filter, after, limit+1)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return control.EventPage{}, err
	}
	defer rows.Close()
	page := control.EventPage{Items: []control.SecurityEvent{}}
	for rows.Next() {
		event, err := scanBrowsedEvent(rows)
		if err != nil {
			return control.EventPage{}, err
		}
		page.Items = append(page.Items, event)
	}
	if err := rows.Err(); err != nil {
		return control.EventPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		page.Next = &control.EventCursor{OccurredAt: last.OccurredAt, ID: last.ID}
	}
	return page, nil
}

func (s *Store) EventFacets(ctx context.Context, filter control.EventFilter) (control.EventFacets, error) {
	where, args := eventWhere(tenancy.FromContext(ctx), filter)
	rows, err := s.db.QueryContext(ctx, `
		WITH selected AS (
			SELECT e.type, `+eventSeveritySQL+` AS severity, `+eventActionSQL+` AS action, e.hook
			FROM event_ingest_outbox e
			WHERE `+strings.Join(where, " AND ")+`
		)
		SELECT CASE WHEN GROUPING(type) = 0 THEN 'type' WHEN GROUPING(severity) = 0 THEN 'severity'
				WHEN GROUPING(action) = 0 THEN 'action' WHEN GROUPING(hook) = 0 THEN 'hook' ELSE 'total' END,
			COALESCE(type, severity, action, hook, ''), count(*)
		FROM selected
		GROUP BY GROUPING SETS ((type), (severity), (action), (hook), ())
	`, args...)
	if err != nil {
		return control.EventFacets{}, err
	}
	defer rows.Close()
	facets := control.EventFacets{Types: map[string]int{}, Severities: map[string]int{}, Actions: map[string]int{}, Hooks: map[string]int{}}
	for rows.Next() {
		var dimension, key string
		var count int
		if err := rows.Scan(&dimension, &key, &count); err != nil {
			return control.EventFacets{}, err
		}
		switch dimension {
		case "total":
			facets.Total = count
		case "type":
			facets.Types[key] = count
		case "severity":
			facets.Severities[key] = count
		case "action":
			facets.Actions[key] = count
		case "hook":
			if key != "" {
				facets.Hooks[key] = count
			}
		}
	}
	return facets, rows.Err()
}

func (s *Store) GetEvent(ctx context.Context, eventID string) (control.SecurityEvent, error) {
	where, args := tenancy.FromContext(ctx).PostgreSQL("e.application_id", []string{"e.id = $1", "e.purged_at IS NULL"}, []any{eventID})
	event, err := scanBrowsedEvent(s.db.QueryRowContext(ctx, browseEvents(`SELECT e.* FROM event_ingest_outbox e WHERE `+strings.Join(where, " AND "), ""), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return control.SecurityEvent{}, control.ErrNotFound
	}
	return event, err
}

func scanBrowsedEvent(row interface{ Scan(...any) error }) (control.SecurityEvent, error) {
	var event control.SecurityEvent
	var attributes string
	var deletedAt sql.NullTime
	var deleter control.EventDeleter
	var agentExists bool
	var agent control.EventAgent
	if err := row.Scan(
		&event.ID, &event.Type, &event.ApplicationID, &event.EnvironmentID, &event.AgentID, &event.PolicyID, &event.PolicyVersion,
		&event.Hook, &event.Algorithm, &event.Severity, &event.Message, &attributes, &event.OccurredAt, &deletedAt,
		&deleter.UserID, &deleter.Name, &deleter.Email,
		&agentExists, &agent.Hostname, &agent.Alias,
	); err != nil {
		return control.SecurityEvent{}, err
	}
	if err := json.Unmarshal([]byte(attributes), &event.Attributes); err != nil {
		return control.SecurityEvent{}, err
	}
	event.OccurredAt = event.OccurredAt.UTC()
	if deletedAt.Valid {
		at := deletedAt.Time.UTC()
		event.DeletedAt, event.DeletedBy = &at, &deleter
	}
	if agentExists {
		agent.ID = event.AgentID
		event.Agent = &agent
	}
	return event, nil
}

// scanOutboxEvent reads an event as analytics receives it.
func scanOutboxEvent(rows *sql.Rows) (control.SecurityEvent, error) {
	var event control.SecurityEvent
	var attributes string
	if err := rows.Scan(
		&event.ID, &event.Type, &event.ApplicationID, &event.EnvironmentID, &event.AgentID, &event.PolicyID, &event.PolicyVersion,
		&event.Hook, &event.Algorithm, &event.Severity, &event.Message, &attributes, &event.OccurredAt,
	); err != nil {
		return control.SecurityEvent{}, err
	}
	return event, json.Unmarshal([]byte(attributes), &event.Attributes)
}

func (s *Store) DeleteEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.delete", eventIDs, func(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
		return updateEvents(ctx, tx, eventIDs,
			`deleted_at = $2, deleted_by = $3, deleted_by_email = (SELECT u.email::text FROM users u WHERE u.id = $3)`,
			`e.deleted_at IS NULL`, now, actorID)
	})
}

func (s *Store) RestoreEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	return s.changeEvents(ctx, actorID, "event.recycle.restore", eventIDs, func(ctx context.Context, tx *sql.Tx, _ time.Time) ([]string, error) {
		return updateEvents(ctx, tx, eventIDs, `deleted_at = NULL, deleted_by = NULL, deleted_by_email = NULL`,
			`e.deleted_at IS NOT NULL AND e.purged_at IS NULL`)
	})
}

// PurgeEvents marks events in the recycle bin purged, which hides them from
// every read at once, and queues their removal from analytics in the same
// transaction; the first removal runs right after commit. Without analytics
// there is nothing to remove, and the payload is cleared at once.
func (s *Store) PurgeEvents(ctx context.Context, actorID string, eventIDs []string) ([]string, error) {
	var job *eventPurge
	purged, err := s.changeEvents(ctx, actorID, "event.recycle.purge", eventIDs, func(ctx context.Context, tx *sql.Tx, now time.Time) ([]string, error) {
		purged, err := updateEvents(ctx, tx, eventIDs, `purged_at = $2`, `e.deleted_at IS NOT NULL AND e.purged_at IS NULL`, now)
		if err != nil || len(purged) == 0 {
			return purged, err
		}
		if s.analytics == nil {
			return purged, clearPurgedPayload(ctx, tx, purged)
		}
		// The job is claimed under its own id for the run right after commit.
		job = &eventPurge{id: control.NewID("prg"), eventIDs: purged, purgedAt: now}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO event_purges (id, event_ids, purged_at, due_at, claimed_by, lease_until)
			VALUES ($1, $2::text[], $3, $3, $1, $4)
		`, job.id, job.eventIDs, now, now.Add(analyticsDeliveryDeadline))
		return purged, err
	})
	if err == nil && job != nil {
		_, _ = s.runEventPurge(ctx, job.id, *job, analyticsDeliveryDeadline)
	}
	return purged, err
}

// changeEvents runs change in one transaction and audits the ids it changed.
func (s *Store) changeEvents(ctx context.Context, actorID string, action string, eventIDs []string, change func(context.Context, *sql.Tx, time.Time) ([]string, error)) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	changed, err := change(ctx, tx, s.now().UTC())
	if err != nil {
		return nil, err
	}
	if len(changed) > 0 {
		if err := s.audit(ctx, tx, actorID, action, "events", map[string]any{"ids": changed, "count": len(changed)}); err != nil {
			return nil, err
		}
	}
	return changed, tx.Commit()
}

// updateEvents sets columns on the events among eventIDs that meet condition
// in the caller's applications and returns the ids it changed, in request
// order. Rows are locked in id order, so overlapping batches cannot deadlock.
// $1 is eventIDs; values follow from $2.
func updateEvents(ctx context.Context, tx *sql.Tx, eventIDs []string, set string, condition string, values ...any) ([]string, error) {
	where, args := tenancy.FromContext(ctx).PostgreSQL("e.application_id", []string{"e.id = locked.id", condition}, append([]any{eventIDs}, values...))
	rows, err := tx.QueryContext(ctx, `
		WITH locked AS (
			SELECT id FROM event_ingest_outbox WHERE id = ANY($1::text[]) ORDER BY id FOR UPDATE
		)
		UPDATE event_ingest_outbox e SET `+set+`
		FROM locked
		WHERE `+strings.Join(where, " AND ")+`
		RETURNING e.id
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	updated := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		updated[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	changed := []string{}
	for _, id := range eventIDs {
		if updated[id] {
			changed = append(changed, id)
			delete(updated, id)
		}
	}
	return changed, nil
}

func sqlPlaceholders(start int, count int) string {
	parts := make([]string, count)
	for i := 0; i < count; i++ {
		parts[i] = fmt.Sprintf("$%d", start+i)
	}
	return strings.Join(parts, ", ")
}
