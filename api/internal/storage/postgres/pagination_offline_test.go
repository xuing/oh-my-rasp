package postgres

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"
)

func TestPostgresEventFreshnessReadsTheLatestOfEachType(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(strings.ToLower(query), "max(occurred_at)") {
			return &sliceRows{
				cols: []string{"type", "max"},
				rows: [][]driver.Value{{"attack", now.Add(-15 * time.Second)}},
			}, nil
		}
		return &sliceRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(1)}}}, nil
	}
	store := NewStore(db, func() time.Time { return now })
	freshness, err := store.EventFreshness(context.Background())
	if err != nil {
		t.Fatalf("EventFreshness: %v", err)
	}
	if got := freshness["attack"]; !got.Equal(now.Add(-15 * time.Second)) {
		t.Fatalf("unexpected attack freshness: %v", got)
	}
}
