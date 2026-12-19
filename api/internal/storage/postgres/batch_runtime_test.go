package postgres

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type ruleOverheadCapturingAnalytics struct {
	captureAnalytics
	recorded [][]control.RuleOverheadSample
}

func (r *ruleOverheadCapturingAnalytics) RecordRuleOverheads(_ context.Context, samples []control.RuleOverheadSample) error {
	r.recorded = append(r.recorded, append([]control.RuleOverheadSample(nil), samples...))
	return nil
}

func TestPostgresIngestEventsBatchIdempotentSQLAndNoDuplicateAlerts(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	seenIDs := map[string]bool{}
	capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		lower := strings.Join(strings.Fields(strings.ToLower(query)), " ")
		if strings.Contains(lower, "insert into event_ingest_outbox") && strings.Contains(lower, "on conflict (id) do nothing returning generation") {
			id := args[0].Value.(string)
			if seenIDs[id] {
				// Simulate ON CONFLICT DO NOTHING returning 0 rows.
				return &sliceRows{cols: []string{"generation"}}, nil
			}
			seenIDs[id] = true
			return &sliceRows{cols: []string{"generation"}, rows: [][]driver.Value{{int64(len(seenIDs))}}}, nil
		}
		if strings.Contains(lower, "from alert_rules") {
			return &sliceRows{
				cols: []string{"id", "application_id", "name", "description", "enabled", "event_type", "severity", "condition", "legacy_condition", "target", "created_at", "updated_at", "activation"},
				rows: [][]driver.Value{{
					"alr_crit", "app_default", "Crit", "", true, "attack", "critical", "severity == critical", true, "https://hooks.example.com", now, now, int64(1),
				}},
			}, nil
		}
		return &sliceRows{cols: []string{"ok"}}, nil
	}

	analytics := &ruleOverheadCapturingAnalytics{}
	store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)

	res, err := store.IngestEventsBatch(context.Background(), []control.SecurityEvent{
		{ID: "evt_dup_1", Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", AgentID: "agt_1", Severity: "critical", Message: "first"},
		{ID: "evt_dup_1", Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", AgentID: "agt_1", Severity: "critical", Message: "duplicate"},
		// Distinct agent reusing the same client_event_id must NOT collide!
		{ID: "evt_dup_1", Type: "attack", ApplicationID: "app_default", EnvironmentID: "env_default", AgentID: "agt_2", Severity: "critical", Message: "other agent"},
	})
	if err != nil {
		t.Fatalf("IngestEventsBatch: %v", err)
	}
	if res.Accepted != 2 || res.Deduplicated != 1 {
		t.Fatalf("expected accepted=2 (agt_1 + agt_2) deduplicated=1 (agt_1 dup), got %+v", res)
	}
	if len(analytics.batches) != 1 || len(analytics.batches[0]) != 2 {
		t.Fatalf("expected ClickHouse batch insert for both distinct agents' newly inserted events, got %#v", analytics.batches)
	}
	if analytics.batches[0][0].ID == analytics.batches[0][1].ID {
		t.Fatalf("expected agent-scoped storage IDs to differ across agt_1 and agt_2, both got %q", analytics.batches[0][0].ID)
	}

	var alertInserts, auditInserts int
	for _, op := range capturedLeaseDriver.ops {
		if op.kind == "exec" && strings.Contains(op.query, "insert into alert_deliveries") {
			alertInserts++
		}
		if op.kind == "exec" && strings.Contains(op.query, "insert into audit_logs") {
			auditInserts++
		}
	}
	if alertInserts != 2 {
		t.Fatalf("expected exactly 2 alert_deliveries inserts (1 per distinct agent, 0 for duplicate), got %d", alertInserts)
	}
	if auditInserts != 0 {
		t.Fatalf("expected 0 audit_logs inserts during batch ingest, got %d", auditInserts)
	}
}

func TestPostgresRecordRuleOverheadDirectToClickHouseNoOutbox(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	samples := []control.RuleOverheadSample{{
		ApplicationID: "app_default",
		EnvironmentID: "env_default",
		RuleID:        "sql_regex",
		Hook:          "sql",
		Executions:    100,
		TotalNS:       5_000_000,
		MaxNS:         250_000,
	}}

	// Disabled ClickHouse -> clean no-op with 0 Postgres ops.
	storeNoCH := NewStore(db, func() time.Time { return now })
	if err := storeNoCH.RecordRuleOverhead(context.Background(), samples); err != nil {
		t.Fatalf("RecordRuleOverhead without ClickHouse: %v", err)
	}
	if len(capturedLeaseDriver.ops) != 0 {
		t.Fatalf("expected 0 Postgres queries when ClickHouse disabled, got %+v", capturedLeaseDriver.ops)
	}

	// Wired ClickHouse -> writes directly to analytics, 0 Postgres ops.
	analytics := &ruleOverheadCapturingAnalytics{}
	storeWithCH := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)
	if err := storeWithCH.RecordRuleOverhead(context.Background(), samples); err != nil {
		t.Fatalf("RecordRuleOverhead with ClickHouse: %v", err)
	}
	if len(capturedLeaseDriver.ops) != 0 {
		t.Fatalf("expected RecordRuleOverhead to bypass Postgres outbox/audit, got %+v", capturedLeaseDriver.ops)
	}
	if len(analytics.recorded) != 1 || len(analytics.recorded[0]) != 1 || analytics.recorded[0][0].TotalNS != 5_000_000 {
		t.Fatalf("expected samples forwarded directly to ClickHouse, got %#v", analytics.recorded)
	}
}
