package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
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

// insertEventSQL inserts one event row, claimed by $16 until the lease
// ($17 seconds) when $16 is not NULL, and returns its generation.
const insertEventSQL = `
	INSERT INTO event_ingest_outbox (
		id, type, application_id, environment_id, agent_id, policy_id, policy_version,
		hook, algorithm, severity, reported_severity, message, attributes, occurred_at, ingested_at, claimed_by, lease_until
	)
	VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15, $16::text,
		CASE WHEN $16::text IS NULL THEN NULL ELSE clock_timestamp() + make_interval(secs => $17::float8) END)`

func eventInsertArgs(event control.SecurityEvent, attributes string, ingestedAt time.Time, claim string) []any {
	var claimedBy any
	if claim != "" {
		claimedBy = claim
	}
	return []any{
		event.ID, event.Type, event.ApplicationID, event.EnvironmentID, event.AgentID, event.PolicyID, event.PolicyVersion,
		event.Hook, event.Algorithm, event.Severity, cmpOr(event.ReportedSeverity, event.Severity), event.Message, attributes,
		event.OccurredAt.UTC(), ingestedAt, claimedBy, inlineDeliveryLease.Seconds(),
	}
}

func cmpOr(value string, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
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
	events, err := s.ClaimEventOutbox(ctx, claim, limit, leaseTTL)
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
	_, _ = s.deliverClaimed(ctx, claim, events)
}

// deliverClaimed projects events and marks them projected, returning how
// many. Events that do not arrive keep their claim, so they are tried again
// once the lease runs out.
func (s *Store) deliverClaimed(ctx context.Context, claim string, events []control.ProjectedEvent) (int, error) {
	if err := s.analytics.ProjectEvents(ctx, events); err != nil {
		return 0, err
	}
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.ID
	}
	if err := s.CompleteEventOutboxDelivery(ctx, claim, ids); err != nil {
		return 0, err
	}
	return len(events), nil
}

// ClaimEventOutbox claims up to limit unprojected, unpurged rows whose lease
// is empty or over, using FOR UPDATE SKIP LOCKED, and commits the claim before
// any analytics I/O. The lease ends leaseTTL after the database's clock now;
// claim is the token the caller completes under and must be unique to this
// claim.
func (s *Store) ClaimEventOutbox(ctx context.Context, claim string, limit int, leaseTTL time.Duration) ([]control.ProjectedEvent, error) {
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
	rows, err := s.db.QueryContext(ctx, `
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
			e.hook, e.algorithm, e.severity, e.message, e.attributes::text, e.occurred_at
	`, limit, claim, leaseTTL.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]control.ProjectedEvent, 0, limit)
	for rows.Next() {
		event, err := scanOutboxEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

// CompleteEventOutboxDelivery marks claimed events projected and clears their
// lease when claim still owns every row in eventIDs; otherwise it returns
// control.ErrLeaseLost, and the rows another attempt holds are left to it
// (projecting them twice leaves one copy). The rows are locked in id order,
// as every writer of several events does.
func (s *Store) CompleteEventOutboxDelivery(ctx context.Context, claim string, eventIDs []string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	res, err := s.db.ExecContext(ctx, `
		WITH locked AS (
			SELECT id FROM event_ingest_outbox WHERE id = ANY($2::text[]) ORDER BY id COLLATE "C" FOR UPDATE
		)
		UPDATE event_ingest_outbox AS e
		SET projected_at = clock_timestamp(),
			claimed_by = NULL,
			lease_until = NULL
		FROM locked
		WHERE e.id = locked.id
			AND e.projected_at IS NULL
			AND e.claimed_by = $1
	`, claim, slices.Clone(eventIDs))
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
	return nil
}

// scanOutboxEvent reads an event as analytics receives it.
func scanOutboxEvent(rows *sql.Rows) (control.ProjectedEvent, error) {
	var event control.ProjectedEvent
	var attributes string
	if err := rows.Scan(
		&event.Generation, &event.ID, &event.Type, &event.ApplicationID, &event.EnvironmentID, &event.AgentID, &event.PolicyID, &event.PolicyVersion,
		&event.Hook, &event.Algorithm, &event.Severity, &event.Message, &attributes, &event.OccurredAt,
	); err != nil {
		return control.ProjectedEvent{}, err
	}
	return event, json.Unmarshal([]byte(attributes), &event.Attributes)
}
