// Package pgtest gives a test a PostgreSQL database of its own on the test
// server: its extensions, locks and rows are no other test's, and it is
// dropped when the test ends.
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ohmyrasp/control-plane/internal/testenv"
)

// Empty returns a database with nothing in it. Options are those of CREATE
// DATABASE, for a test that needs another locale or encoding than the server's.
func Empty(t testing.TB, options ...string) *sql.DB {
	t.Helper()
	return create(t, "template0", options...)
}

// Clone returns a copy of what build makes of an empty database. The server
// keeps what build made as the template name, which later clones copy, so name
// must change with what build does.
func Clone(t testing.TB, name string, build func(context.Context, *sql.DB) error) *sql.DB {
	t.Helper()
	if err := ensureTemplate(t, name, build); err != nil {
		t.Fatalf("build the template database %s: %v", name, err)
	}
	return create(t, name)
}

// DSN names db's database for a program or a driver that opens it itself. Its
// sessions take the settings given, each "name=value".
func DSN(t testing.TB, db *sql.DB, settings ...string) string {
	t.Helper()
	var name string
	if err := db.QueryRowContext(t.Context(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatalf("name the test database: %v", err)
	}
	return dsn(t, name, settings...)
}

// Reopen returns another pool of connections to db's database, whose sessions
// take the settings given.
func Reopen(t testing.TB, db *sql.DB, settings ...string) *sql.DB {
	t.Helper()
	return open(t, DSN(t, db, settings...))
}

func create(t testing.TB, template string, options ...string) *sql.DB {
	t.Helper()
	server := open(t, testenv.Require(t, testenv.PostgresDSN))
	name := "test_" + strings.ToLower(rand.Text())
	if _, err := server.ExecContext(t.Context(), createDatabase(name, template, options...)); err != nil {
		t.Fatalf("create a test database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := server.ExecContext(context.Background(), dropDatabase(name)); err != nil {
			t.Errorf("drop the test database %s: %v", name, err)
		}
	})
	return open(t, dsn(t, name))
}

// templateLock is held while a template is built: the packages under test
// share the server.
const templateLock int64 = 0x6f6d725f74706c74

// ensureTemplate builds the template database name unless the server has it.
// It is marked as a template once it is complete, so a build that was cut off
// starts over.
func ensureTemplate(t testing.TB, name string, build func(context.Context, *sql.DB) error) (err error) {
	ctx := t.Context()
	server := open(t, testenv.Require(t, testenv.PostgresDSN))
	server.SetMaxOpenConns(1) // the session that holds the lock
	complete := func() (is bool, err error) {
		err = server.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1 AND datistemplate)`, name).Scan(&is)
		return is, err
	}
	if done, err := complete(); err != nil || done {
		return err
	}
	if _, err := server.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, templateLock); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, server.Close()) }() // releases the lock
	if done, err := complete(); err != nil || done {
		return err
	}
	for _, statement := range []string{dropDatabase(name), createDatabase(name, "template0")} {
		if _, err := server.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	db := open(t, dsn(t, name))
	// A database in use cannot be copied.
	if err := errors.Join(build(ctx, db), db.Close()); err != nil {
		return err
	}
	_, err = server.ExecContext(ctx, `ALTER DATABASE `+name+` IS_TEMPLATE true`)
	return err
}

func createDatabase(name, template string, options ...string) string {
	return fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s %s`, name, template, strings.Join(options, " "))
}

func dropDatabase(name string) string {
	return `DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`
}

func dsn(t testing.TB, database string, settings ...string) string {
	t.Helper()
	target, err := url.Parse(testenv.Require(t, testenv.PostgresDSN))
	if err != nil {
		t.Fatalf("parse %s: %v", testenv.PostgresDSN, err)
	}
	target.Path = "/" + database
	query := target.Query()
	for _, setting := range settings {
		name, value, _ := strings.Cut(setting, "=")
		query.Set(name, value)
	}
	target.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20") // pgx takes a "+" for itself
	return target.String()
}

func open(t testing.TB, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
