package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// Without analytics storage telemetry has nowhere to go: it is accepted and
// nothing asks Postgres for anything.
func TestTelemetryWithoutAnalyticsStorageDoesNothing(t *testing.T) {
	store := NewStore(openCaptureDB(t), time.Now)
	if err := store.RecordRuleOverhead(context.Background(), []control.RuleOverheadSample{{RuleID: "sql_regex", Hook: "sql", Executions: 100}}); err != nil {
		t.Fatalf("RecordRuleOverhead without ClickHouse: %v", err)
	}
	if len(capturedDriver.ops) != 0 {
		t.Fatalf("expected no Postgres queries when ClickHouse is disabled, got %+v", capturedDriver.ops)
	}
}
