package postgres

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type batchCapturingAnalytics struct {
	captureAnalytics
	batchCalls [][]control.SecurityEvent
}

func (b *batchCapturingAnalytics) IngestEvents(_ context.Context, events []control.SecurityEvent) error {
	if b.err != nil {
		return b.err
	}
	copied := append([]control.SecurityEvent(nil), events...)
	b.batchCalls = append(b.batchCalls, copied)
	b.events = append(b.events, copied...)
	return nil
}

func TestDrainEventOutboxUsesBatchAnalyticsWhenAvailable(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)

	capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if rows, ok := stillClaimedRows(query, args); ok {
			return rows, nil
		}
		if strings.Contains(query, "FOR UPDATE SKIP LOCKED") {
			return &sliceRows{
				cols: []string{
					"id", "type", "application_id", "environment_id", "agent_id",
					"policy_id", "policy_version", "hook", "algorithm", "severity",
					"message", "attributes", "occurred_at",
				},
				rows: [][]driver.Value{
					{"evt_b1", "attack", "app_default", "env_default", "agt_1", "pol_1", int64(1), "sql", "sql_regex", "high", "m1", `{}`, now},
					{"evt_b2", "attack", "app_default", "env_default", "agt_1", "pol_1", int64(1), "sql", "sql_regex", "high", "m2", `{}`, now},
				},
			}, nil
		}
		return &sliceRows{cols: []string{"ok"}}, nil
	}

	capturedLeaseDriver.execHandler = func(query string, _ []driver.NamedValue) (driver.Result, error) {
		if strings.Contains(strings.ToLower(query), "delivered_to_clickhouse_at") {
			return driver.RowsAffected(2), nil
		}
		return driver.RowsAffected(1), nil
	}

	analytics := &batchCapturingAnalytics{}
	store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)
	drained, err := store.DrainEventOutboxWithLease(context.Background(), "worker-batch", 50, 30*time.Second)
	if err != nil {
		t.Fatalf("drain outbox: %v", err)
	}
	if drained != 2 {
		t.Fatalf("expected 2 drained events, got %d", drained)
	}
	if len(analytics.batchCalls) != 1 || len(analytics.batchCalls[0]) != 2 {
		t.Fatalf("expected single batch IngestEvents call with 2 events, got %#v", analytics.batchCalls)
	}
}

func TestPostgresDerivedOfflineAndFreshnessSQL(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	capturedLeaseDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
		lower := strings.ToLower(query)
		if strings.Contains(lower, "from agents") && strings.Contains(lower, "order by last_seen_at desc") {
			return &sliceRows{
				cols: []string{"id", "application_id", "environment_id", "hostname", "alias", "runtime", "version", "status", "last_seen_at", "policy_id", "policy_version", "ignored_at", "runtime_state"},
				rows: [][]driver.Value{
					{"agt_fresh", "app_default", "env_default", "h1", "", "java", "1.0", "online", now.Add(-30 * time.Second), "", int64(0), nil, "null"},
					{"agt_stale", "app_default", "env_default", "h2", "", "java", "1.0", "online", now.Add(-120 * time.Second), "", int64(0), nil, "null"},
				},
			}, nil
		}
		if strings.Contains(lower, "max(occurred_at)") {
			return &sliceRows{
				cols: []string{"type", "max"},
				rows: [][]driver.Value{{"attack", now.Add(-15 * time.Second)}},
			}, nil
		}
		return &sliceRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(1)}}}, nil
	}

	store := NewStore(db, func() time.Time { return now }).WithAgentOfflineTTL(90 * time.Second)

	agents, err := store.ListAgents(context.Background())
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents) != 2 || agents[0].Status != "online" || agents[1].Status != "offline" {
		t.Fatalf("expected agt_fresh=online agt_stale=offline, got %+v", agents)
	}

	freshness, err := store.EventFreshness(context.Background())
	if err != nil {
		t.Fatalf("EventFreshness: %v", err)
	}
	if got := freshness["attack"]; !got.Equal(now.Add(-15 * time.Second)) {
		t.Fatalf("unexpected attack freshness: %v", got)
	}
}
