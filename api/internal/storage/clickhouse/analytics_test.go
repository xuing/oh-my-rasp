package clickhouse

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

type chCaptureDriver struct {
	mu           sync.Mutex
	begins       int
	commits      int
	prepared     []string
	stmtExecs    map[string]int
	queries      []string
	queryArgs    [][]driver.NamedValue
	queryHandler func(query string, args []driver.NamedValue) (driver.Rows, error)
}

func (d *chCaptureDriver) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.begins = 0
	d.commits = 0
	d.prepared = nil
	d.stmtExecs = map[string]int{}
	d.queries = nil
	d.queryArgs = nil
	d.queryHandler = nil
}

func (d *chCaptureDriver) Open(_ string) (driver.Conn, error) {
	return &chCaptureConn{drv: d}, nil
}

type chCaptureConn struct {
	drv *chCaptureDriver
}

func (c *chCaptureConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *chCaptureConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	norm := strings.Join(strings.Fields(strings.ToLower(query)), " ")
	c.drv.mu.Lock()
	c.drv.prepared = append(c.drv.prepared, norm)
	c.drv.mu.Unlock()
	return &chCaptureStmt{drv: c.drv, query: norm}, nil
}

func (c *chCaptureConn) Close() error { return nil }
func (c *chCaptureConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *chCaptureConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.drv.mu.Lock()
	c.drv.begins++
	c.drv.mu.Unlock()
	return &chCaptureTx{drv: c.drv}, nil
}

func (c *chCaptureConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	norm := strings.Join(strings.Fields(strings.ToLower(query)), " ")
	c.drv.mu.Lock()
	c.drv.queries = append(c.drv.queries, norm)
	c.drv.queryArgs = append(c.drv.queryArgs, append([]driver.NamedValue(nil), args...))
	h := c.drv.queryHandler
	c.drv.mu.Unlock()
	if h != nil {
		return h(norm, args)
	}
	return &chEmptyRows{}, nil
}

func (c *chCaptureConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return nil, errors.New("unexpected single-row ExecContext when batch insert expected")
}

type chCaptureTx struct {
	drv *chCaptureDriver
}

func (tx *chCaptureTx) Commit() error {
	tx.drv.mu.Lock()
	tx.drv.commits++
	tx.drv.mu.Unlock()
	return nil
}
func (tx *chCaptureTx) Rollback() error { return nil }

type chCaptureStmt struct {
	drv   *chCaptureDriver
	query string
}

func (s *chCaptureStmt) Close() error  { return nil }
func (s *chCaptureStmt) NumInput() int { return -1 }
func (s *chCaptureStmt) Exec([]driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (s *chCaptureStmt) ExecContext(_ context.Context, _ []driver.NamedValue) (driver.Result, error) {
	s.drv.mu.Lock()
	s.drv.stmtExecs[s.query]++
	s.drv.mu.Unlock()
	return driver.RowsAffected(1), nil
}
func (s *chCaptureStmt) Query([]driver.Value) (driver.Rows, error) {
	return nil, errors.New("not implemented")
}

type chEmptyRows struct{}

func (chEmptyRows) Columns() []string              { return []string{"id"} }
func (chEmptyRows) Close() error                   { return nil }
func (chEmptyRows) Next([]driver.Value) error      { return io.EOF }

var (
	registerCHCapture sync.Once
	chDriver          = &chCaptureDriver{}
)

func openCHCaptureDB(t *testing.T) *sql.DB {
	t.Helper()
	registerCHCapture.Do(func() {
		sql.Register("clickhouse-capture-test", chDriver)
	})
	chDriver.reset()
	db, err := sql.Open("clickhouse-capture-test", "")
	if err != nil {
		t.Fatalf("open fake clickhouse db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestIngestEventsBatchesByTableViaPrepareBatch(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now }).WithAsyncInsert(true)

	events := []control.SecurityEvent{
		{ID: "evt_1", Type: "attack", ApplicationID: "app_1", EnvironmentID: "env_1", AgentID: "agt_1", Severity: "high", Message: "sqli"},
		{ID: "evt_2", Type: "attack", ApplicationID: "app_1", EnvironmentID: "env_1", AgentID: "agt_1", Severity: "high", Message: "rce"},
		{ID: "evt_3", Type: "hook", ApplicationID: "app_1", EnvironmentID: "env_1", AgentID: "agt_1", Hook: "sql", Severity: "low", Message: "hook", Attributes: map[string]any{"latency_us": 120}},
		{ID: "evt_4", Type: "crash", ApplicationID: "app_1", EnvironmentID: "env_1", AgentID: "agt_1", Severity: "critical", Message: "npe"},
	}

	if err := analytics.IngestEvents(context.Background(), events); err != nil {
		t.Fatalf("IngestEvents: %v", err)
	}

	// 3 batches total: security_events (4 rows), hook_events (1 row), crash_events (1 row).
	// No performance_events batch since 0 performance events were included.
	if chDriver.begins != 3 || chDriver.commits != 3 || len(chDriver.prepared) != 3 {
		t.Fatalf("expected 3 prepared batches (security, hook, crash), got begins=%d commits=%d prepared=%v",
			chDriver.begins, chDriver.commits, chDriver.prepared)
	}
	var secRows, hookRows, crashRows int
	for q, n := range chDriver.stmtExecs {
		switch {
		case strings.Contains(q, "insert into security_events"):
			secRows = n
		case strings.Contains(q, "insert into hook_events"):
			hookRows = n
		case strings.Contains(q, "insert into crash_events"):
			crashRows = n
		}
	}
	if secRows != 4 || hookRows != 1 || crashRows != 1 {
		t.Fatalf("unexpected row counts per table batch: security=%d hook=%d crash=%d", secRows, hookRows, crashRows)
	}
}

func TestListEventsIncludesExcludeIDsAndKeysetCursor(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now })

	_, err := analytics.ListEvents(context.Background(), control.SecurityEventQuery{
		Type:             "attack",
		ExcludeIDs:       []string{"evt_del_1", "evt_del_2"},
		CursorOccurredAt: now.Add(-time.Minute),
		CursorID:         "evt_cursor",
		Limit:            10,
	})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(chDriver.queries) != 1 {
		t.Fatalf("expected 1 query, got %d", len(chDriver.queries))
	}
	q := chDriver.queries[0]
	for _, want := range []string{
		"id not in (?, ?)",
		"(occurred_at < ? or (occurred_at = ? and id < ?))",
		"order by occurred_at desc, id desc limit ?",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("expected ClickHouse ListEvents query to contain %q, got: %s", want, q)
		}
	}
}

func TestRecordRuleOverheadsAndWeightedAverageQuery(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now })

	err := analytics.RecordRuleOverheads(context.Background(), []control.RuleOverheadSample{
		{
			BucketStart:   now,
			ApplicationID: "app_1",
			EnvironmentID: "env_1",
			PolicyID:      "pol_1",
			PolicyVersion: 2,
			RuleID:        "sql_regex",
			Hook:          "sql",
			Executions:    1000,
			Blocked:       5,
			TotalNS:       50_000_000,
			MaxNS:         900_000,
		},
		{
			BucketStart:   now,
			ApplicationID: "app_1",
			EnvironmentID: "env_1",
			PolicyID:      "pol_1",
			PolicyVersion: 2,
			RuleID:        "cmd_userinput",
			Hook:          "command",
			Executions:    100,
			Blocked:       1,
			TotalNS:       2_000_000,
			MaxNS:         100_000,
		},
	})
	if err != nil {
		t.Fatalf("RecordRuleOverheads: %v", err)
	}
	if len(chDriver.prepared) != 1 || !strings.Contains(chDriver.prepared[0], "insert into rule_overhead_rollups") || !strings.Contains(chDriver.prepared[0], "total_ns, max_ns") {
		t.Fatalf("expected batched insert into AggregatingMergeTree rule_overhead_rollups, got %v", chDriver.prepared)
	}
	if chDriver.stmtExecs[chDriver.prepared[0]] != 2 {
		t.Fatalf("expected 2 rows in batch, got %d", chDriver.stmtExecs[chDriver.prepared[0]])
	}

	if _, err := analytics.RuleOverhead(context.Background(), "app_1", "pol_1"); err != nil {
		t.Fatalf("RuleOverhead query: %v", err)
	}
	if len(chDriver.queries) != 1 {
		t.Fatalf("expected 1 read query, got %d", len(chDriver.queries))
	}
	q := chDriver.queries[0]
	for _, want := range []string{
		"tofloat64(sum(total_ns)) / tofloat64(sum(executions)) / 1000.0",
		"max(max_ns) / 1000.0",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("expected weighted avg / true max query containing %q, got: %s", want, q)
		}
	}
}
