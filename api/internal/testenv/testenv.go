// Package testenv names the integration services the test suite runs against.
// Every test that needs one fails without it: a suite that skipped would
// report success while checking nothing.
package testenv

import (
	"os"
	"testing"
)

const (
	PostgresDSN   = "OHMYRASP_POSTGRES_TEST_DSN"
	ClickHouseDSN = "OHMYRASP_CLICKHOUSE_TEST_DSN"
	ValkeyAddr    = "OHMYRASP_VALKEY_TEST_ADDR"
)

// Require returns the value of the service variable name, failing the test
// when it is not set.
func Require(t testing.TB, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is not set: the tests need the integration services (see \"Go control-plane API\" in CONTRIBUTING.md)", name)
	}
	return value
}
