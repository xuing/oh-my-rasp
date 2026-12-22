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

// insertEventsSQL inserts the events eventColumns holds ($1 to $14), in id
// order, ingested at $15, and returns the id of each row it stored.
const insertEventsSQL = `
	INSERT INTO event_ingest_outbox (
		id, type, application_id, environment_id, agent_id, policy_id, policy_version,
		hook, algorithm, severity, reported_severity, message, attributes, occurred_at, ingested_at
	)
	SELECT r.id, r.type, r.application_id, r.environment_id, r.agent_id, NULLIF(r.policy_id, ''), r.policy_version,
		r.hook, r.algorithm, r.severity, r.reported_severity, r.message, r.attributes::jsonb, r.occurred_at, $15
	FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::integer[],
		$8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::timestamptz[])
		AS r(id, type, application_id, environment_id, agent_id, policy_id, policy_version,
			hook, algorithm, severity, reported_severity, message, attributes, occurred_at)
	ORDER BY r.id COLLATE "C"
	ON CONFLICT (id) DO NOTHING
	RETURNING id`

// eventColumns holds events as the columns of insertEventsSQL, one array per
// column.
type eventColumns struct {
	ids, types, applications, environments, agents, policies []string
	policyVersions                                           []int64
	hooks, algorithms, severities, reportedSeverities        []string
	messages, attributes                                     []string
	occurredAt                                               []time.Time
}

func (c *eventColumns) add(event control.SecurityEvent) error {
	attributes, err := json.Marshal(event.Attributes)
	if err != nil {
		return err
	}
	c.ids, c.types = append(c.ids, event.ID), append(c.types, event.Type)
	c.applications, c.environments = append(c.applications, event.ApplicationID), append(c.environments, event.EnvironmentID)
	c.agents, c.policies = append(c.agents, event.AgentID), append(c.policies, event.PolicyID)
	c.policyVersions = append(c.policyVersions, int64(event.PolicyVersion))
	c.hooks, c.algorithms = append(c.hooks, event.Hook), append(c.algorithms, event.Algorithm)
	c.severities, c.reportedSeverities = append(c.severities, event.Severity), append(c.reportedSeverities, event.ReportedSeverity)
	c.messages, c.attributes = append(c.messages, event.Message), append(c.attributes, string(attributes))
	c.occurredAt = append(c.occurredAt, event.OccurredAt.Time())
	return nil
}

// args are $1 to $14 of insertEventsSQL.
func (c *eventColumns) args() []any {
	return []any{c.ids, c.types, c.applications, c.environments, c.agents, c.policies, c.policyVersions,
		c.hooks, c.algorithms, c.severities, c.reportedSeverities, c.messages, c.attributes, c.occurredAt}
}

func (s *Store) IngestEvent(ctx context.Context, reported control.SecurityEvent) (control.SecurityEvent, error) {
	if reported.Type == "" {
		return control.SecurityEvent{}, fmt.Errorf("%w: event type is required", control.ErrInvalid)
	}
	event, err := control.IngestedEvent(reported, s.now().UTC())
	if err != nil {
		return control.SecurityEvent{}, err
	}
	event.ID = control.NewID("evt")
	if _, err := s.ingest(ctx, []control.SecurityEvent{event}); err != nil {
		return control.SecurityEvent{}, err
	}
	return event, nil
}

// IngestEventsBatch stores a batch of events. An event whose id is already
// stored, by an earlier send of the batch or earlier in this one, is counted
// as deduplicated and fires no alert again.
func (s *Store) IngestEventsBatch(ctx context.Context, reported []control.SecurityEvent) (control.EventBatchIngestResult, error) {
	if len(reported) == 0 {
		return control.EventBatchIngestResult{}, nil
	}
	now := s.now().UTC()
	events := make([]control.SecurityEvent, len(reported))
	for i := range reported {
		event, err := control.IngestedEvent(reported[i], now)
		if err != nil {
			return control.EventBatchIngestResult{}, err
		}
		if event.ID = control.ScopedBatchEventID(event.ApplicationID, event.EnvironmentID, event.AgentID, event.ID); event.ID == "" {
			event.ID = control.NewID("evt")
		}
		events[i] = event
	}
	stored, err := s.ingest(ctx, events)
	if err != nil {
		return control.EventBatchIngestResult{}, err
	}
	return control.EventBatchIngestResult{Accepted: stored, Deduplicated: len(events) - stored}, nil
}

// ingest stores the events an agent reported, queues the alert deliveries the
// new ones fire and bumps the months they occurred in, in one transaction:
// analytics takes them when it next rebuilds those months (see
// event_projection.go). It returns how many it stored.
func (s *Store) ingest(ctx context.Context, events []control.SecurityEvent) (int, error) {
	now := s.now().UTC()
	return within(ctx, s, agent, func(ctx context.Context, tx *sql.Tx) (int, error) {
		stored, err := insertEvents(ctx, tx, events, now)
		if err != nil {
			return 0, err
		}
		type ruleKey struct{ eventType, applicationID string }
		rules := map[ruleKey][]control.AlertRule{}
		times := make([]control.EventTime, 0, len(stored))
		for _, event := range stored {
			times = append(times, event.OccurredAt)
			key := ruleKey{event.Type, event.ApplicationID}
			if _, ok := rules[key]; !ok {
				if rules[key], err = enabledAlertRulesForEvent(ctx, tx, event.Type, event.ApplicationID); err != nil {
					return 0, err
				}
			}
			if err := queueAlertDeliveries(ctx, tx, rules[key], event, now); err != nil {
				return 0, err
			}
		}
		return len(stored), touchEventMonths(ctx, tx, times)
	})
}

// insertEvents inserts the events in one statement, in id order, the order
// every ingest takes them in, so two batches that share ids wait for each
// other instead of deadlocking on each other's uncommitted rows. An id
// already stored, or repeated in events, is skipped; the first of a repeated
// id is the one stored. It returns the events it stored, in the order given.
func insertEvents(ctx context.Context, tx *sql.Tx, events []control.SecurityEvent, ingestedAt time.Time) ([]control.SecurityEvent, error) {
	order := make([]int, len(events))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(events[a].ID, events[b].ID) })
	order = slices.CompactFunc(order, func(a, b int) bool { return events[a].ID == events[b].ID })
	var columns eventColumns
	for _, i := range order {
		if err := columns.add(events[i]); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, insertEventsSQL, append(columns.args(), ingestedAt)...)
	if err != nil {
		return nil, mapConstraintError(err)
	}
	defer rows.Close()
	inserted := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		inserted[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, mapConstraintError(err)
	}
	stored := make([]control.SecurityEvent, 0, len(inserted))
	for _, event := range events {
		if inserted[event.ID] {
			stored = append(stored, event)
			delete(inserted, event.ID)
		}
	}
	return stored, nil
}

// EventFreshness returns the newest non-deleted event timestamp per event type
// via a single aggregate query instead of scanning full event payloads.
func (s *Store) EventFreshness(ctx context.Context) (map[string]time.Time, error) {
	where, args := tenancy.FromContext(ctx).PostgreSQL("application_id", []string{"deleted_at IS NULL", "type <> ''"}, nil)
	rows, err := s.one().QueryContext(ctx, `SELECT type, MAX(occurred_at) FROM event_ingest_outbox WHERE `+strings.Join(where, " AND ")+` GROUP BY type`, args...)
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

// eventSeveritySQL is the severity every reader uses, which ingest stores;
// eventActionSQL reads a stored row the way control.EventAction reads an
// event, with the same fold and alias table.
var (
	eventSeveritySQL = "e.severity"
	eventActionSQL   = aliasCaseSQL(asciiLowerTrimSQL("e.attributes->>'action'"), control.EventActionAliases)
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
		{"e.remote_addr", filter.RemoteAddr},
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
		add("(strpos(lower(e.message), lower($?)) > 0 OR strpos(lower("+eventRequestURISQL+"), lower($?)) > 0 OR strpos(lower(e.remote_addr), lower($?)) > 0)", filter.Search)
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
// aliased e, with what browsing shows beside each: the agent that reported it
// and the name of the policy it was judged by. The joins see only the rows
// events selected, so a page is cut from the browse index before anything is
// joined to it.
func browseEvents(events string, order string) string {
	return `SELECT e.id, e.type, e.application_id, e.environment_id, e.agent_id, COALESCE(e.policy_id, ''), e.policy_version,
		e.hook, e.algorithm, e.severity, COALESCE(e.reported_severity, ''), e.message, e.attributes::text, e.occurred_at, e.deleted_at,
		COALESCE(e.deleted_by, ''), COALESCE(e.deleted_by_email, ''), COALESCE(e.deleted_by_name, ''),
		a.id IS NOT NULL, COALESCE(a.hostname, ''), COALESCE(a.alias, ''), COALESCE(p.name, '')
	FROM (` + events + `) e
	` + reportedPolicyJoin("p", "e.policy_id", "e.application_id") + `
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
	rows, err := s.one().QueryContext(ctx, query, args...)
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
	rows, err := s.one().QueryContext(ctx, `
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
	event, err := scanBrowsedEvent(s.one().QueryRowContext(ctx, browseEvents(`SELECT e.* FROM event_ingest_outbox e WHERE `+strings.Join(where, " AND "), ""), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return control.SecurityEvent{}, control.ErrNotFound
	}
	return event, err
}

func scanBrowsedEvent(row interface{ Scan(...any) error }) (control.SecurityEvent, error) {
	var event control.SecurityEvent
	var attributes string
	var deletedAt sql.NullTime
	var deletedBy, deletedByEmail, deletedByName string
	var agentExists bool
	var agent control.EventAgent
	if err := row.Scan(
		&event.ID, &event.Type, &event.ApplicationID, &event.EnvironmentID, &event.AgentID, &event.PolicyID, &event.PolicyVersion,
		&event.Hook, &event.Algorithm, &event.Severity, &event.ReportedSeverity, &event.Message, &attributes, &event.OccurredAt, &deletedAt,
		&deletedBy, &deletedByEmail, &deletedByName,
		&agentExists, &agent.Hostname, &agent.Alias, &event.PolicyName,
	); err != nil {
		return control.SecurityEvent{}, err
	}
	if err := json.Unmarshal([]byte(attributes), &event.Attributes); err != nil {
		return control.SecurityEvent{}, err
	}
	if deletedAt.Valid {
		at := deletedAt.Time.UTC()
		deleter := storedActor(deletedBy, deletedByEmail, deletedByName)
		event.DeletedAt, event.DeletedBy = &at, &deleter
	}
	if agentExists {
		agent.ID = event.AgentID
		event.Agent = &agent
	}
	return event, nil
}
