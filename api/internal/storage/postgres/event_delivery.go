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

// Delivery to analytics runs under a claim: the worker sets claimed_by to a
// token of its own and lease_until to a deadline taken from the database's
// clock, which every replica shares. Before it sends, the worker checks in
// one statement that its token still owns the event, the lease has not
// expired and the event is not purged, and it sends with the time left on the
// lease as the deadline, which the analytics client passes to the server as
// the query's maximum execution time. An insert a claim started therefore
// cannot land after its lease ends, which is what a purge waits out before it
// removes an event from analytics for good.
const (
	// inlineDeliveryLease is how long an ingest holds the events it delivers
	// itself right after commit.
	inlineDeliveryLease = 60 * time.Second
	// analyticsDeleteTimeout bounds a deletion a delivery makes of an event
	// that was purged while it was being inserted.
	analyticsDeleteTimeout = 30 * time.Second
)

// insertEventSQL inserts one event row, claimed by $16 until the lease
// ($17 seconds) when $16 is not NULL.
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
// or holding a Postgres transaction open during ClickHouse I/O. Every drain
// claims under a token of its own, so a drain that outlives its lease can
// never be mistaken for the one that took over.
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
func (s *Store) deliverInline(ctx context.Context, claim string, events []control.SecurityEvent) {
	if claim == "" || len(events) == 0 {
		return
	}
	_, _ = s.deliverClaimed(ctx, claim, events)
}

// deliverClaimed sends the events claim still owns to analytics and settles
// the ones that arrived, returning how many. An event that is no longer owned
// (purged, or claimed by another worker after the lease ran out) is left alone.
// Events that do not arrive keep their claim until the lease ends: an insert
// that failed without the client learning its outcome may still complete
// before then, so a retry is not safe sooner, and neither is treating the
// event as never sent.
func (s *Store) deliverClaimed(ctx context.Context, claim string, events []control.SecurityEvent) (int, error) {
	owned, remaining, err := s.stillClaimed(ctx, claim, events)
	if err != nil || len(owned) == 0 {
		return 0, err
	}
	sendCtx, cancel := context.WithTimeout(ctx, remaining)
	sent, sendErr := s.sendToAnalytics(sendCtx, owned)
	cancel()
	if sent == 0 {
		return 0, sendErr
	}
	arrived := eventIDs(owned[:sent])
	s.removePurgedFromAnalytics(ctx, arrived)
	if err := s.CompleteEventOutboxDelivery(ctx, claim, arrived); err != nil {
		return 0, err
	}
	return sent, sendErr
}

// stillClaimed filters events to those claim owns with time left on the
// lease, in one statement, and returns the shortest time left. It is the last
// word before a send: after it, only the lease deadline stops an insert.
func (s *Store) stillClaimed(ctx context.Context, claim string, events []control.SecurityEvent) ([]control.SecurityEvent, time.Duration, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, EXTRACT(EPOCH FROM lease_until - clock_timestamp())::float8
		FROM event_ingest_outbox
		WHERE id = ANY($1::text[]) AND claimed_by = $2 AND delivered_to_clickhouse_at IS NULL
			AND purged_at IS NULL AND lease_until > clock_timestamp()
	`, eventIDs(events), claim)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	left := map[string]float64{}
	shortest := 0.0
	for rows.Next() {
		var id string
		var seconds float64
		if err := rows.Scan(&id, &seconds); err != nil {
			return nil, 0, err
		}
		left[id] = seconds
		if shortest == 0 || seconds < shortest {
			shortest = seconds
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	owned := make([]control.SecurityEvent, 0, len(left))
	for _, event := range events {
		if _, ok := left[event.ID]; ok {
			owned = append(owned, event)
		}
	}
	return owned, time.Duration(shortest * float64(time.Second)), nil
}

// sendToAnalytics inserts events into analytics in order and returns how many
// arrived.
func (s *Store) sendToAnalytics(ctx context.Context, events []control.SecurityEvent) (int, error) {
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

// removePurgedFromAnalytics deletes the events among ids that were purged
// while they were being inserted, which the purge's own deletion may have run
// before. If this fails, the purge's job still deletes them at its final run.
func (s *Store) removePurgedFromAnalytics(ctx context.Context, ids []string) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM event_ingest_outbox WHERE id = ANY($1::text[]) AND purged_at IS NOT NULL`, ids)
	if err != nil {
		return
	}
	defer rows.Close()
	var purged []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return
		}
		purged = append(purged, id)
	}
	if rows.Err() != nil || len(purged) == 0 {
		return
	}
	deleteCtx, cancel := context.WithTimeout(ctx, analyticsDeleteTimeout)
	defer cancel()
	_ = s.analytics.DeleteEvents(deleteCtx, purged)
}

func eventIDs(events []control.SecurityEvent) []string {
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.ID
	}
	return ids
}

// ClaimEventOutbox runs TX 1 of outbox draining: claims up to limit undelivered
// rows whose lease is empty or expired using FOR UPDATE SKIP LOCKED and commits
// the lease before any ClickHouse I/O takes place. The lease deadline is the
// database's clock plus leaseTTL, and claim is the token the caller settles
// under; it must be unique to this claim.
func (s *Store) ClaimEventOutbox(ctx context.Context, claim string, limit int, leaseTTL time.Duration) ([]control.SecurityEvent, error) {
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
		RETURNING e.id, e.type, e.application_id, e.environment_id, e.agent_id, COALESCE(e.policy_id, ''), e.policy_version,
			e.hook, e.algorithm, e.severity, e.message, e.attributes::text, e.occurred_at
	`, limit, claim, leaseTTL.Seconds())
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
// delivered to ClickHouse and clears their lease only when claim still owns
// every row in eventIDs; otherwise returns control.ErrLeaseLost. The rows are
// locked in id order, as every writer of several events does.
func (s *Store) CompleteEventOutboxDelivery(ctx context.Context, claim string, eventIDs []string) error {
	if len(eventIDs) == 0 {
		return nil
	}
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return fmt.Errorf("%w: worker_id is required", control.ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx)
	res, err := tx.ExecContext(ctx, `
		WITH locked AS (
			SELECT id FROM event_ingest_outbox WHERE id = ANY($3::text[]) ORDER BY id COLLATE "C" FOR UPDATE
		)
		UPDATE event_ingest_outbox AS e
		SET delivered_to_clickhouse_at = $1,
			claimed_by = NULL,
			lease_until = NULL
		FROM locked
		WHERE e.id = locked.id
			AND e.delivered_to_clickhouse_at IS NULL
			AND e.claimed_by = $2
	`, s.now().UTC(), claim, slices.Clone(eventIDs))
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
