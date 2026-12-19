package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type leaseTestOp struct {
	kind  string
	query string
}

type leaseCaptureDriver struct {
	mu           sync.Mutex
	ops          []leaseTestOp
	queryHandler func(query string, args []driver.NamedValue) (driver.Rows, error)
	execHandler  func(query string, args []driver.NamedValue) (driver.Result, error)
	txOpen       int
}

func (d *leaseCaptureDriver) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ops = nil
	d.queryHandler = nil
	d.execHandler = nil
	d.txOpen = 0
}

func (d *leaseCaptureDriver) record(kind string, query string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ops = append(d.ops, leaseTestOp{kind: kind, query: strings.Join(strings.Fields(strings.ToLower(query)), " ")})
}

func (d *leaseCaptureDriver) Open(_ string) (driver.Conn, error) {
	return &leaseCaptureConn{drv: d}, nil
}

type leaseCaptureConn struct {
	drv *leaseCaptureDriver
}

func (c *leaseCaptureConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (c *leaseCaptureConn) Close() error { return nil }

// CheckNamedValue lets the statements take any argument, slices included.
func (c *leaseCaptureConn) CheckNamedValue(*driver.NamedValue) error { return nil }
func (c *leaseCaptureConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *leaseCaptureConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.drv.mu.Lock()
	c.drv.txOpen++
	c.drv.mu.Unlock()
	c.drv.record("begin", "")
	return &leaseCaptureTx{drv: c.drv}, nil
}

func (c *leaseCaptureConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.drv.record("query", query)
	c.drv.mu.Lock()
	h := c.drv.queryHandler
	c.drv.mu.Unlock()
	if h != nil {
		return h(query, args)
	}
	return &sliceRows{cols: []string{"ok"}}, nil
}

func (c *leaseCaptureConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.drv.record("exec", query)
	c.drv.mu.Lock()
	h := c.drv.execHandler
	c.drv.mu.Unlock()
	if h != nil {
		return h(query, args)
	}
	return driver.RowsAffected(1), nil
}

type leaseCaptureTx struct {
	drv *leaseCaptureDriver
}

func (tx *leaseCaptureTx) Commit() error {
	tx.drv.mu.Lock()
	tx.drv.txOpen--
	tx.drv.mu.Unlock()
	tx.drv.record("commit", "")
	return nil
}

func (tx *leaseCaptureTx) Rollback() error {
	tx.drv.mu.Lock()
	tx.drv.txOpen--
	tx.drv.mu.Unlock()
	tx.drv.record("rollback", "")
	return nil
}

type sliceRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *sliceRows) Columns() []string { return r.cols }
func (r *sliceRows) Close() error      { return nil }
func (r *sliceRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

var (
	registerLeaseDriver sync.Once
	capturedLeaseDriver = &leaseCaptureDriver{}
)

func openLeaseCaptureDB(t *testing.T) *sql.DB {
	t.Helper()
	registerLeaseDriver.Do(func() {
		sql.Register("worker-lease-capture-test", capturedLeaseDriver)
	})
	capturedLeaseDriver.reset()
	db, err := sql.Open("worker-lease-capture-test", "")
	if err != nil {
		t.Fatalf("open fake db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// stillClaimedRows answers the statement that checks the claim before a
// send: every id asked for is still owned, with thirty seconds of lease left.
func stillClaimedRows(query string, args []driver.NamedValue) (driver.Rows, bool) {
	if !strings.Contains(query, "lease_until > clock_timestamp()") {
		return nil, false
	}
	rows := &sliceRows{cols: []string{"id", "seconds"}}
	for _, id := range args[0].Value.([]string) {
		rows.rows = append(rows.rows, []driver.Value{id, 30.0})
	}
	return rows, true
}

type txStateCheckingAnalytics struct {
	captureAnalytics
	drv          *leaseCaptureDriver
	txOpenOnCall []int
}

func (a *txStateCheckingAnalytics) IngestEvent(ctx context.Context, event control.SecurityEvent) error {
	a.drv.mu.Lock()
	open := a.drv.txOpen
	a.drv.mu.Unlock()
	a.txOpenOnCall = append(a.txOpenOnCall, open)
	return a.captureAnalytics.IngestEvent(ctx, event)
}

func TestDrainEventOutboxWithLeaseUsesTwoPhaseSkipLockedOutsideTx(t *testing.T) {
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
				rows: [][]driver.Value{{
					"evt_lease_1", "attack", "app_default", "env_default", "agt_1",
					"pol_1", int64(1), "sql", "sql_regex", "high",
					"sqli", `{"k":"v"}`, now,
				}},
			}, nil
		}
		return &sliceRows{cols: []string{"ok"}}, nil
	}

	analytics := &txStateCheckingAnalytics{drv: capturedLeaseDriver}
	store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)

	drained, err := store.DrainEventOutboxWithLease(context.Background(), "worker-1", 25, 30*time.Second)
	if err != nil {
		t.Fatalf("drain outbox with lease: %v", err)
	}
	if drained != 1 {
		t.Fatalf("expected 1 drained event, got %d", drained)
	}
	if len(analytics.txOpenOnCall) != 1 || analytics.txOpenOnCall[0] != 0 {
		t.Fatalf("expected ClickHouse IngestEvent to execute OUTSIDE Postgres tx, txOpen=%v", analytics.txOpenOnCall)
	}

	var sawSkipLocked, sawComplete bool
	for _, op := range capturedLeaseDriver.ops {
		if op.kind == "query" && strings.Contains(op.query, "for update skip locked") &&
			strings.Contains(op.query, "set claimed_by = $2") && strings.Contains(op.query, "lease_until = clock_timestamp() + make_interval") {
			sawSkipLocked = true
		}
		if op.kind == "exec" && strings.Contains(op.query, "set delivered_to_clickhouse_at = $1") &&
			strings.Contains(op.query, "claimed_by = null") && strings.Contains(op.query, "lease_until = null") {
			sawComplete = true
		}
	}
	if !sawSkipLocked {
		t.Fatalf("expected TX 1 FOR UPDATE SKIP LOCKED claim query, got %+v", capturedLeaseDriver.ops)
	}
	if !sawComplete {
		t.Fatalf("expected TX 2 outbox completion query clearing lease, got %+v", capturedLeaseDriver.ops)
	}
}

func TestClaimAndCompleteAlertDeliveriesLeaseSQL(t *testing.T) {
	db := openLeaseCaptureDB(t)
	now := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)

	capturedLeaseDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "FOR UPDATE SKIP LOCKED") {
			return &sliceRows{
				cols: []string{
					"id", "application_id", "alert_rule_id", "alert_rule_name", "event_id", "event_type", "severity",
					"target", "status", "attempts", "last_error", "created_at", "delivered_at",
					"claimed_by", "lease_until", "next_attempt_at",
				},
				rows: [][]driver.Value{{
					"adl_1", "app_default", "alr_1", "High SQLi", "evt_1", "attack", "high",
					"https://hooks.example.com/alert", "queued", int64(0), "", now, nil,
					"worker-a", now.Add(30 * time.Second), nil,
				}},
			}, nil
		}
		if strings.Contains(query, "SELECT 1 FROM alert_deliveries") {
			return &sliceRows{cols: []string{"one"}, rows: [][]driver.Value{{int64(1)}}}, nil
		}
		// Simulate 0 rows returned on CompleteAlertDelivery (lease lost to another worker).
		return &sliceRows{cols: []string{
			"id", "application_id", "alert_rule_id", "alert_rule_name", "event_id", "event_type", "severity",
			"target", "status", "attempts", "last_error", "created_at", "delivered_at",
			"claimed_by", "lease_until", "next_attempt_at",
		}}, nil
	}

	store := NewStore(db, func() time.Time { return now })
	claimed, err := store.ClaimAlertDeliveries(context.Background(), "worker-a", 10, 30*time.Second)
	if err != nil {
		t.Fatalf("claim alert deliveries: %v", err)
	}
	if len(claimed) != 1 || claimed[0].ClaimedBy != "worker-a" {
		t.Fatalf("unexpected claimed deliveries: %#v", claimed)
	}

	deliveredAt := now.Add(time.Second)
	_, err = store.CompleteAlertDelivery(context.Background(), "worker-a", "adl_1", "delivered", "", &deliveredAt, nil)
	if !errors.Is(err, control.ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost when row exists but claimed_by no longer matches, got %v", err)
	}

	var sawClaim, sawOwnerGuard bool
	for _, op := range capturedLeaseDriver.ops {
		if op.kind == "query" && strings.Contains(op.query, "for update skip locked") &&
			strings.Contains(op.query, "next_attempt_at is null or next_attempt_at <= $2") &&
			strings.Contains(op.query, "lease_until is null or lease_until <= $2") {
			sawClaim = true
		}
		if op.kind == "query" && strings.Contains(op.query, "update alert_deliveries") &&
			strings.Contains(op.query, "claimed_by = $3") &&
			strings.Contains(op.query, "lease_until > $8") &&
			strings.Contains(op.query, "attempt_count = greatest(attempts, attempt_count) + 1") {
			sawOwnerGuard = true
		}
	}
	if !sawClaim {
		t.Fatalf("expected ClaimAlertDeliveries FOR UPDATE SKIP LOCKED query, got %+v", capturedLeaseDriver.ops)
	}
	if !sawOwnerGuard {
		t.Fatalf("expected CompleteAlertDelivery live lease_until + claimed_by guard and attempt_count update, got %+v", capturedLeaseDriver.ops)
	}
}

func TestInlineIngestClaimsLeaseAndCompleteRequiresExactOwnerCount(t *testing.T) {
	now := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC)

	t.Run("inline IngestEvent assigns lease inside TX and completes with exact token", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		var insertedClaim string
		var completedClaim string
		capturedLeaseDriver.execHandler = func(query string, args []driver.NamedValue) (driver.Result, error) {
			lower := strings.Join(strings.Fields(strings.ToLower(query)), " ")
			if strings.Contains(lower, "insert into event_ingest_outbox") {
				if v, ok := args[15].Value.(string); ok {
					insertedClaim = v
				}
				if _, ok := args[16].Value.(float64); !ok {
					t.Fatalf("expected the inline lease as seconds on the database clock, got %#v", args[16].Value)
				}
			}
			if strings.Contains(lower, "set delivered_to_clickhouse_at = $1") {
				if strings.Contains(lower, "or claimed_by is null") {
					t.Fatalf("CompleteEventOutboxDelivery must strictly require claimed_by = $2, got: %s", lower)
				}
				if v, ok := args[1].Value.(string); ok {
					completedClaim = v
				}
			}
			return driver.RowsAffected(1), nil
		}
		capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
			if rows, ok := stillClaimedRows(query, args); ok {
				return rows, nil
			}
			return &sliceRows{cols: []string{"id"}}, nil
		}

		analytics := &captureAnalytics{}
		store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)
		if _, err := store.IngestEvent(context.Background(), control.SecurityEvent{
			Type:          "attack",
			ApplicationID: "app_default",
			EnvironmentID: "env_default",
			AgentID:       "agt_1",
			Severity:      "high",
			Message:       "inline lease",
		}); err != nil {
			t.Fatalf("IngestEvent: %v", err)
		}
		if insertedClaim == "" || completedClaim != insertedClaim {
			t.Fatalf("expected inline ingest claim %q to match completion claim %q", insertedClaim, completedClaim)
		}
	})

	t.Run("inline IngestEvent keeps its claim when ClickHouse fails", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		capturedLeaseDriver.execHandler = func(query string, _ []driver.NamedValue) (driver.Result, error) {
			lower := strings.Join(strings.Fields(strings.ToLower(query)), " ")
			if strings.Contains(lower, "set claimed_by = null") || strings.Contains(lower, "set delivered_to_clickhouse_at") {
				t.Fatalf("a failed insert may still land before its lease ends, so the claim must stay: %s", lower)
			}
			return driver.RowsAffected(1), nil
		}
		capturedLeaseDriver.queryHandler = func(query string, args []driver.NamedValue) (driver.Rows, error) {
			if rows, ok := stillClaimedRows(query, args); ok {
				return rows, nil
			}
			return &sliceRows{cols: []string{"id"}}, nil
		}

		analytics := &captureAnalytics{err: errors.New("clickhouse down")}
		store := NewStore(db, func() time.Time { return now }).WithEventAnalytics(analytics)
		if _, err := store.IngestEvent(context.Background(), control.SecurityEvent{
			Type:          "attack",
			ApplicationID: "app_default",
			EnvironmentID: "env_default",
			AgentID:       "agt_1",
			Severity:      "high",
			Message:       "inline fail",
		}); err != nil {
			t.Fatalf("IngestEvent should still persist outbox on analytics error: %v", err)
		}
	})

	t.Run("CompleteEventOutboxDelivery returns ErrLeaseLost when affected count mismatches", func(t *testing.T) {
		db := openLeaseCaptureDB(t)
		capturedLeaseDriver.execHandler = func(string, []driver.NamedValue) (driver.Result, error) {
			// Only 1 of 2 claimed rows still owned by worker.
			return driver.RowsAffected(1), nil
		}
		store := NewStore(db, func() time.Time { return now })
		err := store.CompleteEventOutboxDelivery(context.Background(), "worker-1", []string{"evt_1", "evt_2"})
		if !errors.Is(err, control.ErrLeaseLost) {
			t.Fatalf("expected ErrLeaseLost when affected rows (1) != requested (2), got %v", err)
		}
	})
}
