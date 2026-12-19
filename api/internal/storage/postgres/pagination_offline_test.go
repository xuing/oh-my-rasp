package postgres

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"
)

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
