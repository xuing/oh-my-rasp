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
