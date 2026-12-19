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
	allEvents  []control.SecurityEvent
	listCalls  []control.SecurityEventQuery
	honorExcl  bool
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

func (b *batchCapturingAnalytics) ListEvents(_ context.Context, query control.SecurityEventQuery) ([]control.SecurityEvent, error) {
	b.listCalls = append(b.listCalls, query)
	excluded := map[string]bool{}
	if b.honorExcl {
		for _, id := range query.ExcludeIDs {
			excluded[id] = true
		}
	}
	var out []control.SecurityEvent
	for _, e := range b.allEvents {
		if excluded[e.ID] {
			continue
		}
		if !query.CursorOccurredAt.IsZero() {
			if e.OccurredAt.After(query.CursorOccurredAt) {
				continue
			}
			if e.OccurredAt.Equal(query.CursorOccurredAt) && (query.CursorID == "" || e.ID >= query.CursorID) {
				continue
			}
		}
		out = append(out, e)
		if len(out) == query.Limit {
			break
		}
	}
	return out, nil
}

func TestDrainEventOutboxUsesBatchAnalyticsWhenAvailable(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)

	capturedLeaseDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "FOR UPDATE SKIP LOCKED") {
			return &sliceRows{
				cols: []string{
					"id", "type", "application_id", "environment_id", "agent_id",
					"policy_id", "policy_version", "hook", "algorithm", "severity",
					"message", "attributes", "occurred_at", "deleted_at", "deleted_by",
				},
				rows: [][]driver.Value{
					{"evt_b1", "attack", "app_default", "env_default", "agt_1", "pol_1", int64(1), "sql", "sql_regex", "high", "m1", `{}`, now, nil, ""},
					{"evt_b2", "attack", "app_default", "env_default", "agt_1", "pol_1", int64(1), "sql", "sql_regex", "high", "m2", `{}`, now, nil, ""},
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

func TestListEventsSoftDeletePaginationFillsExactLimit(t *testing.T) {
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	// 8 events newest to oldest: evt_8..evt_1; suppose evt_8, evt_7, evt_6 are soft-deleted!
	all := []control.SecurityEvent{
		{ID: "evt_8", Type: "attack", OccurredAt: now.Add(-1 * time.Second)},
		{ID: "evt_7", Type: "attack", OccurredAt: now.Add(-2 * time.Second)},
		{ID: "evt_6", Type: "attack", OccurredAt: now.Add(-3 * time.Second)},
		{ID: "evt_5", Type: "attack", OccurredAt: now.Add(-4 * time.Second)},
		{ID: "evt_4", Type: "attack", OccurredAt: now.Add(-5 * time.Second)},
		{ID: "evt_3", Type: "attack", OccurredAt: now.Add(-6 * time.Second)},
		{ID: "evt_2", Type: "attack", OccurredAt: now.Add(-7 * time.Second)},
		{ID: "evt_1", Type: "attack", OccurredAt: now.Add(-8 * time.Second)},
	}
	deletedSet := map[string]bool{"evt_8": true, "evt_7": true, "evt_6": true}

	t.Run("passes ExcludeIDs into ClickHouse for single-roundtrip full page", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(query, "deleted_at IS NOT NULL") && !strings.Contains(query, "id IN (") {
				return &sliceRows{
					cols: []string{"id"},
					rows: [][]driver.Value{{"evt_8"}, {"evt_7"}, {"evt_6"}},
				}, nil
			}
			// deletedEventIDSet lookup for returned page
			var rows [][]driver.Value
			for _, a := range args {
				if id, ok := a.Value.(string); ok && deletedSet[id] {
					rows = append(rows, []driver.Value{id})
				}
			}
			return &sliceRows{cols: []string{"id"}, rows: rows}, nil
		}

		analytics := &batchCapturingAnalytics{allEvents: all, honorExcl: true}
		store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)

		page, err := store.ListEvents(context.Background(), control.SecurityEventQuery{Type: "attack", Limit: 4})
		if err != nil {
			t.Fatalf("ListEvents: %v", err)
		}
		if len(page) != 4 {
			t.Fatalf("expected full page of 4 active events, got %d (%#v)", len(page), page)
		}
		wantIDs := []string{"evt_5", "evt_4", "evt_3", "evt_2"}
		for i, want := range wantIDs {
			if page[i].ID != want {
				t.Fatalf("page[%d]: want %s, got %s", i, want, page[i].ID)
			}
		}
		if len(analytics.listCalls) != 1 || len(analytics.listCalls[0].ExcludeIDs) != 3 {
			t.Fatalf("expected 1 ClickHouse call with 3 ExcludeIDs, got %#v", analytics.listCalls)
		}
	})

	t.Run("keyset loops cleanly when analytics does not honor ExcludeIDs", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(query, "deleted_at IS NOT NULL") && !strings.Contains(query, "id IN (") {
				return &sliceRows{
					cols: []string{"id"},
					rows: [][]driver.Value{{"evt_8"}, {"evt_7"}, {"evt_6"}},
				}, nil
			}
			var rows [][]driver.Value
			for _, a := range args {
				if id, ok := a.Value.(string); ok && deletedSet[id] {
					rows = append(rows, []driver.Value{id})
				}
			}
			return &sliceRows{cols: []string{"id"}, rows: rows}, nil
		}

		analytics := &batchCapturingAnalytics{allEvents: all, honorExcl: false}
		store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)

		page, err := store.ListEvents(context.Background(), control.SecurityEventQuery{Type: "attack", Limit: 4})
		if err != nil {
			t.Fatalf("ListEvents: %v", err)
		}
		if len(page) != 4 {
			t.Fatalf("expected keyset loop to fill full page of 4 active events, got %d (%#v)", len(page), page)
		}
		wantIDs := []string{"evt_5", "evt_4", "evt_3", "evt_2"}
		for i, want := range wantIDs {
			if page[i].ID != want {
				t.Fatalf("page[%d]: want %s, got %s", i, want, page[i].ID)
			}
		}
		if len(analytics.listCalls) != 2 || analytics.listCalls[1].CursorID != "evt_5" {
			t.Fatalf("expected 2 keyset-paginated ClickHouse calls, got %#v", analytics.listCalls)
		}
	})

	t.Run("falls back to PostgreSQL when hop loop finishes short of limit", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		// Build 50 soft-deleted events in ClickHouse so all 10 hops return deleted rows.
		manyDeleted := make([]control.SecurityEvent, 50)
		manyDeletedSet := map[string]bool{}
		for i := range manyDeleted {
			id := "evt_del_" + string(rune('a'+(i%26))) + "_" + time.Duration(i).String()
			manyDeleted[i] = control.SecurityEvent{ID: id, Type: "attack", OccurredAt: now.Add(-time.Duration(i+1) * time.Second)}
			manyDeletedSet[id] = true
		}

		var sawPostgresFallback bool
		capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
			lower := strings.Join(strings.Fields(strings.ToLower(query)), " ")
			if strings.Contains(lower, "select id from event_ingest_outbox where deleted_at is not null") && !strings.Contains(lower, "id in (") {
				return &sliceRows{cols: []string{"id"}, rows: [][]driver.Value{{"evt_del_0"}}}, nil
			}
			if strings.Contains(lower, "id in (") {
				var rows [][]driver.Value
				for _, a := range args {
					if id, ok := a.Value.(string); ok && manyDeletedSet[id] {
						rows = append(rows, []driver.Value{id})
					}
				}
				return &sliceRows{cols: []string{"id"}, rows: rows}, nil
			}
			if strings.Contains(lower, "from event_ingest_outbox") && strings.Contains(lower, "deleted_at is null") {
				sawPostgresFallback = true
				return &sliceRows{
					cols: []string{
						"id", "type", "application_id", "environment_id", "agent_id",
						"policy_id", "policy_version", "hook", "algorithm", "severity",
						"message", "attributes", "occurred_at", "deleted_at", "deleted_by",
					},
					rows: [][]driver.Value{
						{"evt_pg_1", "attack", "app_default", "env_default", "agt_1", "", int64(0), "sql", "sql_regex", "high", "pg1", `{}`, now.Add(-time.Hour), nil, ""},
						{"evt_pg_2", "attack", "app_default", "env_default", "agt_1", "", int64(0), "sql", "sql_regex", "high", "pg2", `{}`, now.Add(-2 * time.Hour), nil, ""},
					},
				}, nil
			}
			return &sliceRows{cols: []string{"id"}}, nil
		}

		analytics := &batchCapturingAnalytics{allEvents: manyDeleted, honorExcl: false}
		store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)

		page, err := store.ListEvents(context.Background(), control.SecurityEventQuery{Type: "attack", Limit: 2})
		if err != nil {
			t.Fatalf("ListEvents fallback: %v", err)
		}
		if !sawPostgresFallback {
			t.Fatal("expected ListEvents to fall back to PostgreSQL when ClickHouse hop loop underfills limit")
		}
		if len(page) != 2 || page[0].ID != "evt_pg_1" || page[1].ID != "evt_pg_2" {
			t.Fatalf("expected 2 fallback PostgreSQL events, got %#v", page)
		}
	})
}

func TestPostgresAgentConnectivityUsesTheConfiguredThreshold(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	var cutoff time.Time
	capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		lower := strings.ToLower(query)
		if strings.Contains(lower, "count(*) from classified") {
			return &sliceRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(2)}}}, nil
		}
		if strings.Contains(lower, "from agents g") {
			for _, arg := range args {
				if at, ok := arg.Value.(time.Time); ok {
					cutoff = at
				}
			}
			return &sliceRows{
				cols: []string{"id", "application_id", "environment_id", "hostname", "alias", "runtime", "version", "status", "last_seen_at", "created_at", "ignored_at",
					"runtime_state", "connectivity", "policy_status", "inconsistent", "assignment_id", "scope_kind", "assigned_at", "policy_id", "policy_name", "version", "rollout"},
				rows: [][]driver.Value{
					{"agt_fresh", "app_default", "env_default", "h1", "", "java", "1.0", "online", now.Add(-30 * time.Second), now, nil, "null", "online", "unassigned", false, "", "", nil, "", "", int64(0), ""},
					{"agt_stale", "app_default", "env_default", "h2", "", "java", "1.0", "online", now.Add(-120 * time.Second), now, nil, "null", "offline", "unassigned", false, "", "", nil, "", "", int64(0), ""},
				},
			}, nil
		}
		if strings.Contains(lower, "from system_settings") || strings.Contains(lower, "from policy_assignments") {
			return &sliceRows{cols: []string{"value"}}, nil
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

	agents, err := store.ListAgents(context.Background(), control.AgentQuery{})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents.Items) != 2 || agents.Total != 2 || agents.Items[0].Connectivity != control.AgentOnline || agents.Items[1].Connectivity != control.AgentOffline {
		t.Fatalf("expected the connectivity the database derived, got %+v", agents)
	}
	if !cutoff.Equal(now.Add(-90 * time.Second)) {
		t.Fatalf("the database derives offline from the configured threshold: cutoff %v", cutoff)
	}

	freshness, err := store.EventFreshness(context.Background())
	if err != nil {
		t.Fatalf("EventFreshness: %v", err)
	}
	if got := freshness["attack"]; !got.Equal(now.Add(-15 * time.Second)) {
		t.Fatalf("unexpected attack freshness: %v", got)
	}
}

func TestEventIDPredicate(t *testing.T) {
	where, args := eventFilters(control.SecurityEventQuery{ID: "evt_old"})
	if len(where) != 1 || where[0] != "id = $1" || len(args) != 1 || args[0] != "evt_old" {
		t.Fatalf("unexpected id predicate %v with %v", where, args)
	}
}
