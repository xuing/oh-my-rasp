package postgres

import (
	"context"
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

func TestPostgresRecordRuleOverheadDirectToClickHouseNoOutbox(t *testing.T) {
	db := openCaptureDB(t)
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
	if len(capturedDriver.ops) != 0 {
		t.Fatalf("expected 0 Postgres queries when ClickHouse disabled, got %+v", capturedDriver.ops)
	}

	// Wired ClickHouse -> writes directly to analytics, 0 Postgres ops.
	analytics := &ruleOverheadCapturingAnalytics{}
	storeWithCH := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)
	if err := storeWithCH.RecordRuleOverhead(context.Background(), samples); err != nil {
		t.Fatalf("RecordRuleOverhead with ClickHouse: %v", err)
	}
	if len(capturedDriver.ops) != 0 {
		t.Fatalf("expected RecordRuleOverhead to bypass Postgres outbox/audit, got %+v", capturedDriver.ops)
	}
	if len(analytics.recorded) != 1 || len(analytics.recorded[0]) != 1 || analytics.recorded[0][0].TotalNS != 5_000_000 {
		t.Fatalf("expected samples forwarded directly to ClickHouse, got %#v", analytics.recorded)
	}
}
