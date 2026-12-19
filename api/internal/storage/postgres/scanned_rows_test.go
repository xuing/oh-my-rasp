package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// scannedRows counts what the store hands Go, at the one place every query
// passes: the rows each statement returns through the driver. A query nobody
// thought to instrument cannot hide a collection, which an observation placed
// in the store beside the query it knows of could.
type scannedRows struct {
	mu         sync.Mutex
	statements []*scannedStatement
}

type scannedStatement struct {
	query string
	rows  int
}

// countingRows opens a connection pool to the store's database whose every
// query is counted, and returns the store on it with the count.
func countingRows(t *testing.T, store *Store) (*Store, *scannedRows) {
	t.Helper()
	dsn, ok := connectionStrings.Load(store.db)
	if !ok {
		t.Fatal("the store was not opened by an integration helper")
	}
	config, err := pgx.ParseConfig(dsn.(string))
	if err != nil {
		t.Fatal(err)
	}
	counted := &scannedRows{}
	db := sql.OpenDB(countingConnector{Connector: stdlib.GetConnector(*config), counted: counted})
	t.Cleanup(func() { _ = db.Close() })
	own := *store
	own.db = db
	return &own, counted
}

// reset forgets what was scanned so far.
func (c *scannedRows) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statements = nil
}

// total is the rows all statements since the last reset returned.
func (c *scannedRows) total() (total int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, statement := range c.statements {
		total += statement.rows
	}
	return total
}

// most is the most rows one statement returned.
func (c *scannedRows) most() (most int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, statement := range c.statements {
		most = max(most, statement.rows)
	}
	return most
}

// statementCount is how many statements ran.
func (c *scannedRows) statementCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.statements)
}

// describe lists the statements for a failure message.
func (c *scannedRows) describe() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out strings.Builder
	for _, statement := range c.statements {
		query := strings.Join(strings.Fields(statement.query), " ")
		fmt.Fprintf(&out, "\n  %.100s -> %d rows", query, statement.rows)
	}
	return out.String()
}

type countingConnector struct {
	driver.Connector
	counted *scannedRows
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, counted: c.counted}, nil
}

// countingConn forwards everything to the driver's connection, which also
// implements the argument conversion pgx's array and jsonb arguments need.
type countingConn struct {
	driver.Conn
	counted *scannedRows
}

func (c *countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	statement := &scannedStatement{query: query}
	c.counted.mu.Lock()
	c.counted.statements = append(c.counted.statements, statement)
	c.counted.mu.Unlock()
	return &countingResult{Rows: rows, counted: c.counted, statement: statement}, nil
}

func (c *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.counted.mu.Lock()
	c.counted.statements = append(c.counted.statements, &scannedStatement{query: query})
	c.counted.mu.Unlock()
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *countingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	return c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, query)
}

func (c *countingConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, options)
}

func (c *countingConn) Ping(ctx context.Context) error {
	if pinger, ok := c.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return nil
}

func (c *countingConn) CheckNamedValue(value *driver.NamedValue) error {
	if checker, ok := c.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

func (c *countingConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (c *countingConn) IsValid() bool {
	validator, ok := c.Conn.(driver.Validator)
	return !ok || validator.IsValid()
}

type countingResult struct {
	driver.Rows
	counted   *scannedRows
	statement *scannedStatement
}

func (r *countingResult) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err == nil {
		r.counted.mu.Lock()
		r.statement.rows++
		r.counted.mu.Unlock()
	}
	return err
}
