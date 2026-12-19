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
	claim := s.inlineDeliveryClaim()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return control.SecurityEvent{}, err
	}
	defer rollback(tx)
	projected := control.ProjectedEvent{SecurityEvent: event}
	if err := tx.QueryRowContext(ctx, insertEventSQL+` RETURNING generation`, eventInsertArgs(event, string(attrs), now, claim)...).Scan(&projected.Generation); err != nil {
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
	s.deliverInline(ctx, claim, []control.ProjectedEvent{projected})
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
	claim := s.inlineDeliveryClaim()
	prepared := make([]control.ProjectedEvent, len(events))
	for i, event := range events {
		event.ID = control.ScopedBatchEventID(event.ApplicationID, event.EnvironmentID, event.AgentID, event.ID)
		if event.ID == "" {
			event.ID = control.NewID("evt")
		}
		if event.OccurredAt.IsZero() {
			event.OccurredAt = now
		}
		prepared[i] = control.ProjectedEvent{SecurityEvent: event}
	}
	// Rows are inserted in id order, the order every batch uses, so two
	// batches that share ids wait for each other instead of deadlocking on
	// each other's uncommitted rows. A stable sort keeps the first of a
	// repeated id the one that is stored.
	order := make([]int, len(prepared))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(prepared[a].ID, prepared[b].ID) })
	var result control.EventBatchIngestResult
	stored := make([]bool, len(prepared))
	for _, i := range order {
		event := prepared[i].SecurityEvent
		attrs, err := json.Marshal(emptyMap(event.Attributes))
		if err != nil {
			return control.EventBatchIngestResult{}, err
		}
		err = tx.QueryRowContext(ctx, insertEventSQL+`
			ON CONFLICT (id) DO NOTHING
			RETURNING generation
		`, eventInsertArgs(event, string(attrs), now, claim)...).Scan(&prepared[i].Generation)
		if errors.Is(err, sql.ErrNoRows) {
			result.Deduplicated++
			continue
		}
		if err != nil {
			return control.EventBatchIngestResult{}, mapConstraintError(err)
		}
		result.Accepted++
		stored[i] = true
	}
	inserted := make([]control.ProjectedEvent, 0, result.Accepted)
	for i, event := range prepared {
		if stored[i] {
			inserted = append(inserted, event)
		}
	}

	// Evaluate alert_rules strictly for newly inserted events, caching rules per (type, application_id).
	type ruleKey struct {
		eventType     string
		applicationID string
	}
	rulesCache := make(map[ruleKey][]control.AlertRule)
	for _, projected := range inserted {
		event := projected.SecurityEvent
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

	s.deliverInline(ctx, claim, inserted)
	return result, nil
}

// UndeliveredEventOutboxCount returns the number of events analytics has not
// acknowledged yet, exposed as a /metrics backlog gauge.
func (s *Store) UndeliveredEventOutboxCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM event_ingest_outbox WHERE projected_at IS NULL AND purged_at IS NULL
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
		e.hook, e.algorithm, e.severity, COALESCE(e.reported_severity, e.severity), e.message, e.attributes::text, e.occurred_at, e.deleted_at,
		COALESCE(e.deleted_by, ''), COALESCE(u.name, ''), COALESCE(u.email::text, e.deleted_by_email, ''),
		a.id IS NOT NULL, COALESCE(a.hostname, ''), COALESCE(a.alias, '')
	FROM (` + events + `) e
	LEFT JOIN users u ON u.id = e.deleted_by
	LEFT JOIN agents a ON a.id = e.agent_id
		AND EXISTS (SELECT 1 FROM applications live WHERE live.id = a.application_id AND live.deleted_at IS NULL)` + order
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

// EventFacets counts what filter selects in one statement, so the counts
// come from one snapshot. Hooks are the busiest MaxEventHookFacets, chosen in
// SQL so the cost of a response does not grow with the hooks producers invent.
func (s *Store) EventFacets(ctx context.Context, filter control.EventFilter) (control.EventFacets, error) {
	where, args := eventWhere(tenancy.FromContext(ctx), filter)
	args = append(args, control.MaxEventHookFacets)
	rows, err := s.db.QueryContext(ctx, `
		WITH selected AS (
			SELECT e.type, `+eventSeveritySQL+` AS severity, `+eventActionSQL+` AS action, e.hook
			FROM event_ingest_outbox e
			WHERE `+strings.Join(where, " AND ")+`
		), dimensions AS (
			SELECT CASE WHEN GROUPING(type) = 0 THEN 'type' WHEN GROUPING(severity) = 0 THEN 'severity'
					WHEN GROUPING(action) = 0 THEN 'action' ELSE 'total' END AS dimension,
				COALESCE(type, severity, action, '') AS key, count(*) AS count
			FROM selected
			GROUP BY GROUPING SETS ((type), (severity), (action), ())
		), hooks AS (
			SELECT 'hook' AS dimension, hook AS key, count(*) AS count
			FROM selected
			WHERE hook <> ''
			GROUP BY hook
			ORDER BY count(*) DESC, hook COLLATE "C"
			LIMIT $`+fmt.Sprint(len(args))+`
		)
		SELECT dimension, key, count FROM dimensions
		UNION ALL
		SELECT dimension, key, count FROM hooks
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
			facets.Hooks[key] = count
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
		&event.Hook, &event.Algorithm, &event.Severity, &event.ReportedSeverity, &event.Message, &attributes, &event.OccurredAt, &deletedAt,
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
