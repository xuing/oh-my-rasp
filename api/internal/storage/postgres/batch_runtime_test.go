package postgres

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type ruleOverheadCapturingAnalytics struct {
	batchCapturingAnalytics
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
		if strings.Contains(lower, "insert into event_ingest_outbox") && strings.Contains(lower, "on conflict (id) do nothing returning id") {
			id := args[0].Value.(string)
			if seenIDs[id] {
				// Simulate ON CONFLICT DO NOTHING returning 0 rows.
				return &sliceRows{cols: []string{"id"}}, nil
			}
			seenIDs[id] = true
			return &sliceRows{cols: []string{"id"}, rows: [][]driver.Value{{id}}}, nil
		}
		if strings.Contains(lower, "from alert_rules") {
			return &sliceRows{
				cols: []string{"id", "application_id", "name", "description", "enabled", "event_type", "severity", "condition", "target", "created_at", "updated_at"},
				rows: [][]driver.Value{{
					"alr_crit", "app_default", "Crit", "", true, "attack", "critical", "severity == critical", "https://hooks.example.com", now, now,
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
	})
	if err != nil {
		t.Fatalf("IngestEventsBatch: %v", err)
	}
	if res.Accepted != 1 || res.Deduplicated != 1 {
		t.Fatalf("expected accepted=1 deduplicated=1, got %+v", res)
	}
	if len(analytics.batchCalls) != 1 || len(analytics.batchCalls[0]) != 1 {
		t.Fatalf("expected ClickHouse batch insert ONLY for newly inserted event, got %#v", analytics.batchCalls)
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
	if alertInserts != 1 {
		t.Fatalf("expected exactly 1 alert_deliveries insert (never for duplicate), got %d", alertInserts)
	}
	if auditInserts != 0 {
		t.Fatalf("expected 0 audit_logs inserts during batch ingest, got %d", auditInserts)
	}
}

func TestPostgresHeartbeatRuntimeStateAndUnknownAgent404(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)

	capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		lower := strings.ToLower(query)
		if strings.Contains(lower, "select secret_hash") {
			return &sliceRows{
				cols: []string{"secret_hash"},
				rows: [][]driver.Value{{hashSecret("valid-secret")}},
			}, nil
		}
		if strings.Contains(lower, "select application_id, environment_id from agents") {
			// Unknown agent row missing -> ErrAgentNotFound.
			return &sliceRows{cols: []string{"application_id", "environment_id"}}, nil
		}
		if strings.Contains(lower, "update agents") && strings.Contains(lower, "jsonb_build_object('runtime_state'") {
			return &sliceRows{
				cols: []string{"id", "application_id", "environment_id", "hostname", "alias", "runtime", "version", "status", "last_seen_at", "policy_id", "policy_version", "ignored_at", "runtime_state"},
				rows: [][]driver.Value{{
					"agt_1", "app_default", "env_default", "host-1", "", "java", "1.0", "online", now, "pol_1", int64(2), nil, args[3].Value.(string),
				}},
			}, nil
		}
		return &sliceRows{cols: []string{"ok"}}, nil
	}

	store := NewStore(db, func() time.Time { return now })

	// Valid app secret + unknown agent -> ErrAgentNotFound (404).
	err := store.AuthorizeAgent(context.Background(), "app_default", "valid-secret", "", "agt_deleted")
	if !errors.Is(err, control.ErrAgentNotFound) {
		t.Fatalf("expected ErrAgentNotFound, got %v", err)
	}
	// Bad secret -> ErrUnauthorized (401).
	err = store.AuthorizeAgent(context.Background(), "app_default", "bad-secret", "", "agt_deleted")
	if !errors.Is(err, control.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bad secret, got %v", err)
	}

	refused := true
	misses := 2
	agent, err := store.HeartbeatAgent(context.Background(), "agt_1", "online", &control.AgentRuntimeState{
		Mode:                "block",
		OutsideRequest:      "log",
		ControlWriteRefused: &refused,
		HookMissesCount:     &misses,
		AgentLine:           "jdk25",
	})
	if err != nil {
		t.Fatalf("HeartbeatAgent: %v", err)
	}
	if agent.RuntimeState == nil || agent.RuntimeState.OutsideRequest != "log" || agent.RuntimeState.ControlWriteRefused == nil || !*agent.RuntimeState.ControlWriteRefused || *agent.RuntimeState.HookMissesCount != 2 {
		t.Fatalf("expected runtime_state parsed from JSONB labels, got %#v", agent.RuntimeState)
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
