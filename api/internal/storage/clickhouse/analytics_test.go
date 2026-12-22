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
	stmtExecArgs map[string][][]driver.NamedValue
	queries      []string
	queryArgs    [][]driver.NamedValue
	queryHandler func(query string, args []driver.NamedValue) (driver.Rows, error)
	prepareErr   func(query string) error
}

func (d *chCaptureDriver) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.begins = 0
	d.commits = 0
	d.prepared = nil
	d.stmtExecs = map[string]int{}
	d.stmtExecArgs = map[string][][]driver.NamedValue{}
	d.queries = nil
	d.queryArgs = nil
	d.queryHandler = nil
	d.prepareErr = nil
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
	errFn := c.drv.prepareErr
	c.drv.prepared = append(c.drv.prepared, norm)
	c.drv.mu.Unlock()
	if errFn != nil {
		if err := errFn(norm); err != nil {
			return nil, err
		}
	}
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
func (s *chCaptureStmt) ExecContext(_ context.Context, args []driver.NamedValue) (driver.Result, error) {
	s.drv.mu.Lock()
	s.drv.stmtExecs[s.query]++
	s.drv.stmtExecArgs[s.query] = append(s.drv.stmtExecArgs[s.query], append([]driver.NamedValue(nil), args...))
	s.drv.mu.Unlock()
	return driver.RowsAffected(1), nil
}
func (s *chCaptureStmt) Query([]driver.Value) (driver.Rows, error) {
	return nil, errors.New("not implemented")
}

type chEmptyRows struct{}

func (chEmptyRows) Columns() []string         { return []string{"id"} }
func (chEmptyRows) Close() error              { return nil }
func (chEmptyRows) Next([]driver.Value) error { return io.EOF }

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

type chValueRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *chValueRows) Columns() []string { return r.cols }
func (r *chValueRows) Close() error      { return nil }
func (r *chValueRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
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
	if len(chDriver.prepared) != 1 || !strings.Contains(chDriver.prepared[0], "insert into rule_overhead_rollups_v2") || !strings.Contains(chDriver.prepared[0], "total_ns, max_ns") {
		t.Fatalf("expected batched insert into AggregatingMergeTree rule_overhead_rollups_v2, got %v", chDriver.prepared)
	}
	if chDriver.stmtExecs[chDriver.prepared[0]] != 2 {
		t.Fatalf("expected 2 rows in batch, got %d", chDriver.stmtExecs[chDriver.prepared[0]])
	}

	if _, err := analytics.ruleOverhead(context.Background(), control.ObservabilityQuery{ApplicationID: "app_1"}); err != nil {
		t.Fatalf("rule overhead query: %v", err)
	}
	if len(chDriver.queries) != 1 {
		t.Fatalf("expected 1 read query, got %d", len(chDriver.queries))
	}
	q := chDriver.queries[0]
	for _, want := range []string{
		"from rule_overhead_rollups_v2",
		"sum(executions) as total_executions",
		"sum(blocked) as total_blocked",
		"sum(total_ns) as sum_total_ns",
		"max(max_ns) as max_rule_ns",
		"tofloat64(sum_total_ns) / tofloat64(total_executions) / 1000.0",
		"max_rule_ns / 1000.0",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("expected non-nested weighted avg / true max query containing %q, got: %s", want, q)
		}
	}
	if strings.Contains(q, "sum(executions) as executions") {
		t.Fatalf("query must not shadow column name executions with alias: %s", q)
	}
}

func TestObservabilityFleetMaxAgentCPUAndNonNestedRuleOverhead(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now })

	chDriver.queryHandler = func(query string, _ []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "max(agent_avg_cpu)") {
			return &chValueRows{
				cols: []string{"count", "max_cpu"},
				rows: [][]driver.Value{{uint64(150), float64(42.75)}},
			}, nil
		}
		return &chEmptyRows{}, nil
	}

	report, err := analytics.Observability(context.Background(), control.ObservabilityQuery{ApplicationID: "app_1"})
	if err != nil {
		t.Fatalf("Observability: %v", err)
	}
	if report.MaxAgentCPUOverheadPCT == nil || *report.MaxAgentCPUOverheadPCT != 42.75 {
		t.Fatalf("expected fleet-wide MaxAgentCPUOverheadPCT=42.75, got %v", report.MaxAgentCPUOverheadPCT)
	}
	var sawRuleV2, sawFleetCPU bool
	for _, q := range chDriver.queries {
		if strings.Contains(q, "from rule_overhead_rollups_v2") {
			sawRuleV2 = true
			if strings.Contains(q, "sum(executions) as executions") {
				t.Fatalf("Observability ruleOverhead must not shadow column name executions: %s", q)
			}
		}
		if strings.Contains(q, "max(agent_avg_cpu)") {
			sawFleetCPU = true
			if strings.Contains(q, "limit 100") {
				t.Fatalf("fleet-wide CPU max query must NOT truncate at LIMIT 100: %s", q)
			}
		}
	}
	if !sawRuleV2 || !sawFleetCPU {
		t.Fatalf("expected both rule_overhead_rollups_v2 and fleet CPU max queries, got %v", chDriver.queries)
	}
}
