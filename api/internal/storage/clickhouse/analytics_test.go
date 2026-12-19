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
	// Secondary detail tables must run BEFORE security_events.
	if !strings.Contains(chDriver.prepared[len(chDriver.prepared)-1], "insert into security_events") {
		t.Fatalf("expected security_events to be inserted LAST after detail tables, got order: %v", chDriver.prepared)
	}
}

func TestIngestEventsSecondaryFailureDoesNotDuplicateSecurityEventsOrWrittenDetailTable(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now })

	events := []control.SecurityEvent{
		{ID: "evt_h1", Type: "hook", ApplicationID: "app_1", EnvironmentID: "env_1", AgentID: "agt_1", Hook: "sql", Severity: "low", Message: "hook"},
		{ID: "evt_c1", Type: "crash", ApplicationID: "app_1", EnvironmentID: "env_1", AgentID: "agt_1", Severity: "critical", Message: "crash"},
	}

	// Attempt 1: hook_events succeeds, crash_events fails -> security_events MUST NOT run.
	failCrash := true
	chDriver.prepareErr = func(query string) error {
		if failCrash && strings.Contains(query, "insert into crash_events") {
			return errors.New("clickhouse transient crash table error")
		}
		return nil
	}
	if err := analytics.IngestEvents(context.Background(), events); err == nil {
		t.Fatal("expected error when crash_events insert fails")
	}
	for q := range chDriver.stmtExecs {
		if strings.Contains(q, "insert into security_events") {
			t.Fatalf("security_events must NOT be written when secondary table insert fails")
		}
	}

	// Attempt 2 (retry): crash_events succeeds; hook_events is NOT duplicated; security_events written once.
	failCrash = false
	if err := analytics.IngestEvents(context.Background(), events); err != nil {
		t.Fatalf("retry IngestEvents: %v", err)
	}
	var hookRows, crashRows, secRows int
	for q, n := range chDriver.stmtExecs {
		switch {
		case strings.Contains(q, "insert into hook_events"):
			hookRows = n
		case strings.Contains(q, "insert into crash_events"):
			crashRows = n
		case strings.Contains(q, "insert into security_events"):
			secRows = n
		}
	}
	if hookRows != 1 || crashRows != 1 || secRows != 2 {
		t.Fatalf("expected exactly-once writes across retry (hook=1 crash=1 security=2), got hook=%d crash=%d security=%d",
			hookRows, crashRows, secRows)
	}
}

func TestListEventsIncludesExcludeIDsAndKeysetCursor(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 456_000_000, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now })
	cursorAt := now.Add(-time.Minute)

	_, err := analytics.ListEvents(context.Background(), control.SecurityEventQuery{
		ID:               "evt_target",
		Type:             "attack",
		ExcludeIDs:       []string{"evt_del_1", "evt_del_2"},
		CursorOccurredAt: cursorAt,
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
		"where id = ?",
		"id not in (?, ?)",
		"(occurred_at < fromunixtimestamp64milli(?) or (occurred_at = fromunixtimestamp64milli(?) and id < ?))",
		"order by occurred_at desc, id desc limit ?",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("expected ClickHouse ListEvents query to contain %q, got: %s", want, q)
		}
	}
	wantMS := cursorAt.UTC().UnixMilli()
	foundMS := 0
	for _, arg := range chDriver.queryArgs[0] {
		if v, ok := arg.Value.(int64); ok && v == wantMS {
			foundMS++
		}
	}
	if foundMS != 2 {
		t.Fatalf("expected cursor millisecond timestamp %d bound twice, got args %+v", wantMS, chDriver.queryArgs[0])
	}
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

func TestIngestEventsPopulatesAlgorithmCanonicalWhileKeepingObservedAlgorithmVerbatim(t *testing.T) {
	db := openCHCaptureDB(t)
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	analytics := NewAnalytics(db, func() time.Time { return now })

	events := []control.SecurityEvent{
		{
			ID:            "evt_legacy_write",
			Type:          "attack",
			ApplicationID: "app_1",
			EnvironmentID: "env_1",
			AgentID:       "agt_1",
			Hook:          "writefile",
			Algorithm:     "java8_file_script_write",
			Severity:      "high",
			Message:       "legacy script write",
		},
		{
			ID:            "evt_derby_jdbc",
			Type:          "attack",
			ApplicationID: "app_1",
			EnvironmentID: "env_1",
			AgentID:       "agt_1",
			Hook:          "jdbc",
			Algorithm:     "java8_jdbc_derby_code_loading",
			Severity:      "critical",
			Message:       "derby jdbc",
		},
	}

	if err := analytics.IngestEvents(context.Background(), events); err != nil {
		t.Fatalf("IngestEvents: %v", err)
	}

	var secQuery string
	for _, q := range chDriver.prepared {
		if strings.Contains(q, "insert into security_events") {
			secQuery = q
			break
		}
	}
	if secQuery == "" || !strings.Contains(secQuery, "algorithm, algorithm_canonical") {
		t.Fatalf("expected security_events INSERT to include algorithm_canonical column, got %v", chDriver.prepared)
	}
	rows := chDriver.stmtExecArgs[secQuery]
	if len(rows) != 2 {
		t.Fatalf("expected 2 inserted rows, got %d", len(rows))
	}
	// Column indices: 0=id, 1=type, 2=app, 3=env, 4=agent, 5=policy_id, 6=policy_ver, 7=hook, 8=algorithm, 9=algorithm_canonical
	if gotAlg, gotCanon := rows[0][8].Value, rows[0][9].Value; gotAlg != "java8_file_script_write" || gotCanon != "writeFile_script" {
		t.Fatalf("row 0: expected verbatim=java8_file_script_write canonical=writeFile_script, got %v / %v", gotAlg, gotCanon)
	}
	if gotAlg, gotCanon := rows[1][8].Value, rows[1][9].Value; gotAlg != "java8_jdbc_derby_code_loading" || gotCanon != "jdbc_derby_code_loading" {
		t.Fatalf("row 1: expected verbatim=java8_jdbc_derby_code_loading canonical=jdbc_derby_code_loading, got %v / %v", gotAlg, gotCanon)
	}
}
