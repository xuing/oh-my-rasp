package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// Analytics is a projection of event_ingest_outbox keyed by each row's
// generation (see migration 040). Delivering projects a generation, and a
// purge retracts it with a tombstone that wins in whichever order the two
// reach analytics, so neither side needs to know when the other's writes land.
// A claim (claimed_by, a token unique to one attempt, until lease_until on the
// database's clock) only spreads the work across replicas: it keeps two
// replicas from sending the same rows at once and makes a failed attempt wait
// for its lease to run out before the rows are tried again.

// inlineDeliveryLease is how long an ingest holds the events it delivers
// itself right after commit.
const inlineDeliveryLease = 60 * time.Second

// insertEventsSQL inserts the events eventColumns holds ($1 to $14), in id
// order, ingested at $15 and claimed by $16 until the lease ($17 seconds)
// when $16 is not NULL. It returns the id and generation of each row it
// stored.
const insertEventsSQL = `
	INSERT INTO event_ingest_outbox (
		id, type, application_id, environment_id, agent_id, policy_id, policy_version,
		hook, algorithm, severity, reported_severity, message, attributes, occurred_at, ingested_at, claimed_by, lease_until
	)
	SELECT r.id, r.type, r.application_id, r.environment_id, r.agent_id, NULLIF(r.policy_id, ''), r.policy_version,
		r.hook, r.algorithm, r.severity, r.reported_severity, r.message, r.attributes::jsonb, r.occurred_at, $15, $16::text,
		CASE WHEN $16::text IS NULL THEN NULL ELSE clock_timestamp() + make_interval(secs => $17::float8) END
	FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::integer[],
		$8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::timestamptz[])
		AS r(id, type, application_id, environment_id, agent_id, policy_id, policy_version,
			hook, algorithm, severity, reported_severity, message, attributes, occurred_at)
	ORDER BY r.id COLLATE "C"
	ON CONFLICT (id) DO NOTHING
	RETURNING id, generation`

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
	c.occurredAt = append(c.occurredAt, event.OccurredAt.UTC())
	return nil
}

// args are $1 to $14 of insertEventsSQL.
func (c *eventColumns) args() []any {
	return []any{c.ids, c.types, c.applications, c.environments, c.agents, c.policies, c.policyVersions,
		c.hooks, c.algorithms, c.severities, c.reportedSeverities, c.messages, c.attributes, c.occurredAt}
}

// DrainEventOutbox projects events that were stored but not yet projected
// into analytics (inline delivery at ingest failed, or the row predates the
// projection).
func (s *Store) DrainEventOutbox(ctx context.Context, limit int) (int, error) {
	return s.DrainEventOutboxWithLease(ctx, control.NewID("outbox"), limit, 60*time.Second)
}

// DrainEventOutboxWithLease claims up to limit unprojected events, projects
// them and marks them projected, holding no Postgres transaction during the
// analytics write. Every drain claims under a token of its own.
func (s *Store) DrainEventOutboxWithLease(ctx context.Context, workerID string, limit int, leaseTTL time.Duration) (int, error) {
	if s.analytics == nil {
		return 0, nil
	}
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		workerID = control.NewID("outbox")
	}
	claim := workerID + ":" + control.NewID("claim")
	events, err := s.claimEventOutbox(ctx, claim, limit, leaseTTL)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	return s.deliverClaimed(ctx, claim, events)
}

// inlineDeliveryClaim is the token an ingest claims the rows it inserts with
// when analytics is configured, so it can deliver them itself right after
// commit while the outbox worker leaves them alone. It is empty without
// analytics, which leaves the rows unclaimed for any replica that has some.
func (s *Store) inlineDeliveryClaim() string {
	if s.analytics == nil {
		return ""
	}
	return control.NewID("inline")
}

// deliverInline hands freshly committed events to analytics under the
// ingest's inline claim; the outbox worker retries whatever does not arrive.
func (s *Store) deliverInline(ctx context.Context, claim string, events []control.ProjectedEvent) {
	if claim == "" || len(events) == 0 {
		return
	}
	claimed := make([]claimedEvent, len(events))
	for i, event := range events {
		claimed[i] = claimedEvent{ProjectedEvent: event}
	}
	_, _ = s.deliverClaimed(ctx, claim, claimed)
}

// claimedEvent is an event a delivery holds, with the number of times its
// projection failed alone.
type claimedEvent struct {
	control.ProjectedEvent
	attempts int
}

// deliverClaimed projects events and marks them projected, returning how
// many, in the parts writeInParts makes. Events that do not arrive keep their
// claim, so they are tried again once the lease runs out, or later when their
// own write failed.
func (s *Store) deliverClaimed(ctx context.Context, claim string, events []claimedEvent) (int, error) {
	return writeInParts(events, analyticsWrite[claimedEvent]{
		occurredAt:   func(e claimedEvent) time.Time { return e.OccurredAt },
		failedBefore: func(e claimedEvent) bool { return e.attempts > 0 },
		write: func(part []claimedEvent) error {
			projected := make([]control.ProjectedEvent, len(part))
			for i, e := range part {
				projected[i] = e.ProjectedEvent
			}
			return s.analytics.ProjectEvents(ctx, projected)
		},
		settle: func(part []claimedEvent) error { return s.CompleteEventOutboxDelivery(ctx, claim, claimedIDs(part)) },
		fail: func(e claimedEvent) error {
			return s.transact(ctx, eventProjectionJob, func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `
					UPDATE event_ingest_outbox
					SET projection_attempts = projection_attempts + 1,
						lease_until = GREATEST(lease_until, clock_timestamp() + make_interval(secs => $3::float8))
					WHERE id = $1 AND claimed_by = $2 AND projected_at IS NULL
				`, e.ID, claim, analyticsRetryDelay(e.attempts+1).Seconds())
				return err
			})
		},
	})
}

func claimedIDs(events []claimedEvent) []string {
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.ID
	}
	return ids
}

// claimEventOutbox claims up to limit unprojected, unpurged rows whose lease
// is empty or over, using FOR UPDATE SKIP LOCKED, and commits the claim before
// any analytics I/O. The lease ends leaseTTL after the database's clock now;
// claim is the token the caller completes under and must be unique to this
// claim.
func (s *Store) claimEventOutbox(ctx context.Context, claim string, limit int, leaseTTL time.Duration) ([]claimedEvent, error) {
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return nil, fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	if limit <= 0 {
		limit = 100
	}
	if leaseTTL <= 0 {
		leaseTTL = 60 * time.Second
	}
	return within(ctx, s, eventProjectionJob, func(ctx context.Context, tx *sql.Tx) ([]claimedEvent, error) {
		rows, err := tx.QueryContext(ctx, `
			WITH candidates AS (
				SELECT id
				FROM event_ingest_outbox
				WHERE projected_at IS NULL
					AND purged_at IS NULL
					AND (lease_until IS NULL OR lease_until <= clock_timestamp())
				ORDER BY ingested_at ASC, id ASC
				LIMIT $1
				FOR UPDATE SKIP LOCKED
			)
			UPDATE event_ingest_outbox AS e
			SET claimed_by = $2,
				lease_until = clock_timestamp() + make_interval(secs => $3::float8)
			FROM candidates
			WHERE e.id = candidates.id
			RETURNING e.generation, e.id, e.type, e.application_id, e.environment_id, e.agent_id, COALESCE(e.policy_id, ''), e.policy_version,
				e.hook, e.algorithm, e.severity, e.message, e.attributes::text, e.occurred_at, e.projection_attempts
		`, limit, claim, leaseTTL.Seconds())
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		events := make([]claimedEvent, 0, limit)
		for rows.Next() {
			var event claimedEvent
			var attributes string
			if err := rows.Scan(
				&event.Generation, &event.ID, &event.Type, &event.ApplicationID, &event.EnvironmentID, &event.AgentID, &event.PolicyID, &event.PolicyVersion,
				&event.Hook, &event.Algorithm, &event.Severity, &event.Message, &attributes, &event.OccurredAt, &event.attempts,
			); err != nil {
				return nil, err
			}
			if err := json.Unmarshal([]byte(attributes), &event.Attributes); err != nil {
				return nil, err
			}
			events = append(events, event)
		}
		return events, rows.Err()
	})
}

// CompleteEventOutboxDelivery marks claimed events projected and clears their
// lease when claim still owns every row in eventIDs; otherwise it returns
// control.ErrLeaseLost, and the rows another attempt holds are left to it
// (projecting them twice leaves one copy).
func (s *Store) CompleteEventOutboxDelivery(ctx context.Context, claim string, eventIDs []string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	completed, err := within(ctx, s, eventProjectionJob, func(ctx context.Context, tx *sql.Tx) (int64, error) {
		result, err := tx.ExecContext(ctx, `
			UPDATE event_ingest_outbox
			SET projected_at = clock_timestamp(), claimed_by = NULL, lease_until = NULL
			WHERE id = ANY($2::text[]) AND projected_at IS NULL AND claimed_by = $1
		`, claim, eventIDs)
		if err != nil {
			return 0, err
		}
		return result.RowsAffected()
	})
	if err != nil {
		return err
	}
	if completed != int64(len(eventIDs)) {
		return control.ErrLeaseLost
	}
	return nil
}
