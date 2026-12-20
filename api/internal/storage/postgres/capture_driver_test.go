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
)

type capturedOp struct {
	kind  string
	query string
}

// captureDriver is a database/sql driver for tests that records the
// statements a store sends and answers them through the handlers a test
// sets, so a test can check the SQL without a database.
type captureDriver struct {
	mu           sync.Mutex
	ops          []capturedOp
	queryHandler func(query string, args []driver.NamedValue) (driver.Rows, error)
	execHandler  func(query string, args []driver.NamedValue) (driver.Result, error)
	txOpen       int
}

func (d *captureDriver) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ops = nil
	d.queryHandler = nil
	d.execHandler = nil
	d.txOpen = 0
}

func (d *captureDriver) record(kind string, query string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ops = append(d.ops, capturedOp{kind: kind, query: strings.Join(strings.Fields(strings.ToLower(query)), " ")})
}

func (d *captureDriver) Open(_ string) (driver.Conn, error) {
	return &captureConn{drv: d}, nil
}

type captureConn struct {
	drv *captureDriver
}

func (c *captureConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (c *captureConn) Close() error { return nil }

// CheckNamedValue lets the statements take any argument, slices included.
func (c *captureConn) CheckNamedValue(*driver.NamedValue) error { return nil }
func (c *captureConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *captureConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.drv.mu.Lock()
	c.drv.txOpen++
	c.drv.mu.Unlock()
	c.drv.record("begin", "")
	return &captureTx{drv: c.drv}, nil
}

func (c *captureConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.drv.record("query", query)
	c.drv.mu.Lock()
	h := c.drv.queryHandler
	c.drv.mu.Unlock()
	if h != nil {
		return h(query, args)
	}
	return &sliceRows{cols: []string{"ok"}}, nil
}

func (c *captureConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.drv.record("exec", query)
	c.drv.mu.Lock()
	h := c.drv.execHandler
	c.drv.mu.Unlock()
	if h != nil {
		return h(query, args)
	}
	return driver.RowsAffected(1), nil
}

type captureTx struct {
	drv *captureDriver
}

func (tx *captureTx) Commit() error {
	tx.drv.mu.Lock()
	tx.drv.txOpen--
	tx.drv.mu.Unlock()
	tx.drv.record("commit", "")
	return nil
}

func (tx *captureTx) Rollback() error {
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
	registerCaptureDriver sync.Once
	capturedDriver        = &captureDriver{}
)

func openCaptureDB(t *testing.T) *sql.DB {
	t.Helper()
	registerCaptureDriver.Do(func() {
		sql.Register("capture-test", capturedDriver)
	})
	capturedDriver.reset()
	db, err := sql.Open("capture-test", "")
	if err != nil {
		t.Fatalf("open fake db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
