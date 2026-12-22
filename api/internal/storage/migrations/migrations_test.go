package migrations

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestPostgresMigrationsAreSequentialAndCoverControlPlaneTables(t *testing.T) {
	got, err := List(Postgres)
	if err != nil {
		t.Fatalf("list postgres migrations: %v", err)
	}
	if len(got) != 59 {
		t.Fatalf("expected 59 postgres migrations, got %d", len(got))
	}
	combined := combineSQL(got)
	required := []string{
		"CREATE EXTENSION IF NOT EXISTS citext",
		"CREATE TABLE IF NOT EXISTS organizations",
		"CREATE TABLE IF NOT EXISTS users",
		"CREATE TABLE IF NOT EXISTS user_application_scopes",
		"CREATE TABLE IF NOT EXISTS sessions",
		"CREATE TABLE IF NOT EXISTS applications",
		"CREATE TABLE IF NOT EXISTS environments",
		"CREATE TABLE IF NOT EXISTS agents",
		"CREATE TABLE IF NOT EXISTS policies",
		"CREATE TABLE IF NOT EXISTS policy_versions",
		"CREATE TABLE IF NOT EXISTS dependency_inventory",
		"CREATE TABLE IF NOT EXISTS audit_logs",
		"CREATE TABLE IF NOT EXISTS system_settings",
		"CREATE TABLE IF NOT EXISTS alert_rules",
		"CREATE TABLE IF NOT EXISTS alert_deliveries",
		"CREATE TABLE IF NOT EXISTS event_ingest_outbox",
		"CREATE TABLE IF NOT EXISTS event_months",
		"CREATE TABLE IF NOT EXISTS daemon_settings",
		"CREATE TABLE IF NOT EXISTS daemon_workloads",
		"agent_secret_value",
		"injection_status",
		"idx_alert_rules_enabled_severity",
		"idx_alert_deliveries_status",
		"idx_applications_policy_assignment",
		"idx_environments_policy_assignment",
		"idx_daemon_workloads_application",
		"idx_daemon_workloads_node_updated",
		"idx_daemon_workloads_injection_status",
		"ALTER TABLE organizations",
		"idx_users_organization_disabled",
		"idx_users_roles",
		"idx_users_account_key",
		"CHECK (canary_percent BETWEEN 0 AND 100)",
		"roles TEXT[] NOT NULL",
		"rules JSONB NOT NULL",
		"delivered_to_clickhouse_at",
		"package_path",
		"vulnerabilities JSONB",
		"idx_dependency_inventory_vulnerabilities",
		"CREATE TABLE IF NOT EXISTS baseline_findings",
		"idx_baseline_findings_scope_status",
		"deleted_at TIMESTAMPTZ",
		"idx_event_ingest_outbox_deleted_time",
		"ignored_at TIMESTAMPTZ",
		"idx_agents_ignored_last_seen",
		"alert_rules_event_type_check",
		"'error'",
		"CREATE TABLE IF NOT EXISTS application_settings",
		"idx_application_settings_app_key",
		"idx_application_settings_environment_key",
		"CREATE TABLE protection_settings",
		"idx_protection_settings_application",
		"idx_protection_settings_environment",
		"DELETE FROM system_settings",
		"ADD COLUMN IF NOT EXISTS application_id TEXT REFERENCES applications(id) ON DELETE CASCADE",
		"idx_alert_rules_application_enabled",
		"idx_alert_deliveries_application_created",
		"DROP TABLE IF EXISTS daemon_workloads",
		"DROP TABLE IF EXISTS daemon_settings",
		"DROP COLUMN IF EXISTS agent_secret_value",
		"ADD COLUMN IF NOT EXISTS claimed_by TEXT",
		"ADD COLUMN IF NOT EXISTS lease_until TIMESTAMPTZ",
		"ADD COLUMN IF NOT EXISTS attempt_count INT NOT NULL DEFAULT 0",
		"ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ",
		"idx_alert_deliveries_claimable",
		"idx_alert_deliveries_lease_retry",
		"idx_event_ingest_outbox_claimable",
		"idx_applications_organization_name_active",
		"WHERE deleted_at IS NULL",
		"DROP CONSTRAINT IF EXISTS applications_organization_id_name_key",
		"CREATE TABLE IF NOT EXISTS installation_state",
		"idx_event_ingest_outbox_browse",
		"idx_event_ingest_outbox_remote_addr",
		"CREATE TABLE IF NOT EXISTS event_retractions",
		"CREATE TABLE IF NOT EXISTS policy_assignments",
		"idx_policy_assignments_current",
		"ADD COLUMN IF NOT EXISTS assignment_revision BIGINT NOT NULL DEFAULT 0",
	}
	for _, fragment := range required {
		if !strings.Contains(combined, fragment) {
			t.Fatalf("postgres migrations missing %q", fragment)
		}
	}
}

func TestClickHouseMigrationsCoverEventAndOverheadPipelines(t *testing.T) {
	got, err := List(ClickHouse)
	if err != nil {
		t.Fatalf("list clickhouse migrations: %v", err)
	}
	if len(got) != 18 {
		t.Fatalf("expected 18 clickhouse migrations, got %d", len(got))
	}
	combined := combineSQL(got)
	required := []string{
		"CREATE TABLE IF NOT EXISTS security_events",
		"CREATE TABLE IF NOT EXISTS hook_events",
		"CREATE TABLE IF NOT EXISTS performance_events",
		"CREATE TABLE IF NOT EXISTS crash_events",
		"CREATE TABLE IF NOT EXISTS dependency_observations",
		"CREATE TABLE IF NOT EXISTS rule_overhead_rollups",
		"CREATE TABLE IF NOT EXISTS rule_overhead_rollups_v2",
		"ENGINE = MergeTree",
		"ENGINE = ReplacingMergeTree",
		"ENGINE = SummingMergeTree",
		"ENGINE = AggregatingMergeTree",
		"ENGINE = ReplacingMergeTree(row_version, is_deleted)",
		"CONSTRAINT generation_assigned CHECK generation > 0",
		"algorithm_canonical String DEFAULT algorithm",
		"SimpleAggregateFunction(sum, UInt64)",
		"SimpleAggregateFunction(max, UInt64)",
		"total_ns",
		"max_ns",
		"p95_latency_us",
		"policy_version UInt32",
		"DROP TABLE IF EXISTS hook_events",
		"DROP TABLE IF EXISTS crash_events",
		"PARTITION BY month",
		"latency_us Nullable(UInt64)",
	}
	for _, fragment := range required {
		if !strings.Contains(combined, fragment) {
			t.Fatalf("clickhouse migrations missing %q", fragment)
		}
	}
	m008 := got[7]
	if strings.Contains(strings.ToUpper(m008.SQL), "CREATE OR REPLACE") || strings.Contains(strings.ToUpper(m008.SQL), "DROP TABLE") {
		t.Fatalf("migration 008 must be non-destructive and idempotent, got:\n%s", m008.SQL)
	}
}

func TestApplicationSettingsMigrationBackfillsMovedGlobalSettings(t *testing.T) {
	got, err := List(Postgres)
	if err != nil {
		t.Fatalf("list postgres migrations: %v", err)
	}
	migration := got[32]
	if migration.Name != "033_create_application_settings.sql" {
		t.Fatalf("expected application settings migration at 033, got %s", migration.Name)
	}
	required := []string{
		"CREATE TABLE IF NOT EXISTS application_settings",
		"CROSS JOIN moved_settings",
		"LEFT JOIN system_settings s ON s.key = m.key",
		"COALESCE(s.value, m.default_value)",
		"ON CONFLICT (application_id, key) WHERE environment_id IS NULL DO NOTHING",
		"DELETE FROM system_settings",
		"'alerts.delivery'",
		"'dependency.vulnerability_policy'",
		"'protection.allowlist'",
		"'protection.hardening'",
	}
	for _, fragment := range required {
		if !strings.Contains(migration.SQL, fragment) {
			t.Fatalf("application settings migration missing %q", fragment)
		}
	}
}

func TestUnsupportedDialectIsRejected(t *testing.T) {
	if _, err := List(Dialect("sqlite")); err == nil {
		t.Fatal("expected unsupported dialect error")
	}
}

func TestRecordMigrationStatementUsesDriverPlaceholders(t *testing.T) {
	if got := recordMigrationStatement(Postgres); !strings.Contains(got, "$1") {
		t.Fatalf("expected postgres placeholders, got %q", got)
	}
	if got := recordMigrationStatement(ClickHouse); !strings.Contains(got, "?") {
		t.Fatalf("expected clickhouse placeholders, got %q", got)
	}
}

func combineSQL(migrations []Migration) string {
	var builder strings.Builder
	for i, migration := range migrations {
		if migration.Version != i+1 {
			panic("migration list is not sequential")
		}
		builder.WriteString(migration.SQL)
		builder.WriteByte('\n')
	}
	return builder.String()
}

type migEvent struct {
	target string
	query  string
}

type migCaptureDriver struct {
	mu     sync.Mutex
	events []migEvent
	// pending is how many of the newest Postgres migrations report as not
	// yet applied; failOn makes any statement containing it fail.
	pending int
	failOn  string
}

func (d *migCaptureDriver) reset() {
	d.mu.Lock()
	d.events = nil
	d.pending = 0
	d.failOn = ""
	d.mu.Unlock()
}

func (d *migCaptureDriver) record(target string, query string) {
	d.mu.Lock()
	d.events = append(d.events, migEvent{target: target, query: strings.Join(strings.Fields(strings.ToLower(query)), " ")})
	d.mu.Unlock()
}

func (d *migCaptureDriver) Open(dsn string) (driver.Conn, error) {
	return &migCaptureConn{drv: d, target: dsn}, nil
}

type migCaptureConn struct {
	drv    *migCaptureDriver
	target string
}

func (c *migCaptureConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *migCaptureConn) Close() error                        { return nil }
func (c *migCaptureConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *migCaptureConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	begin := "begin"
	if level := sql.IsolationLevel(opts.Isolation); level != sql.LevelDefault {
		begin += " " + level.String()
	}
	c.drv.record(c.target, begin)
	return migCaptureTx{conn: c}, nil
}
func (c *migCaptureConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.drv.record(c.target, query)
	c.drv.mu.Lock()
	failOn := c.drv.failOn
	c.drv.mu.Unlock()
	if failOn != "" && strings.Contains(strings.ToLower(query), failOn) {
		return nil, errors.New("injected failure")
	}
	return driver.RowsAffected(1), nil
}
func (c *migCaptureConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.drv.record(c.target, query)
	dialect, pending := Postgres, c.drv.pending
	if c.target == "ch" {
		dialect, pending = ClickHouse, 0
	}
	all, err := List(dialect)
	if err != nil {
		return nil, err
	}
	var rows [][]driver.Value
	for v := 1; v <= len(all)-pending; v++ {
		rows = append(rows, []driver.Value{int64(v)})
	}
	return &migSliceRows{rows: rows}, nil
}

type migCaptureTx struct{ conn *migCaptureConn }

func (tx migCaptureTx) Commit() error {
	tx.conn.drv.record(tx.conn.target, "commit")
	return nil
}

func (tx migCaptureTx) Rollback() error {
	tx.conn.drv.record(tx.conn.target, "rollback")
	return nil
}

type migSliceRows struct {
	rows [][]driver.Value
	idx  int
}

func (r *migSliceRows) Columns() []string { return []string{"version"} }
func (r *migSliceRows) Close() error      { return nil }
func (r *migSliceRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

var (
	registerMigDriver sync.Once
	migDriver         = &migCaptureDriver{}
)

// openCaptureDB opens target ("pg" or "ch") on the recording driver.
func openCaptureDB(t *testing.T, target string) *sql.DB {
	t.Helper()
	registerMigDriver.Do(func() {
		sql.Register("migrations-lock-capture-test", migDriver)
	})
	db, err := sql.Open("migrations-lock-capture-test", target)
	if err != nil {
		t.Fatalf("open fake %s: %v", target, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// captureMigration applies one migration on the recording driver, with no
// version applied before it, and returns the steps of its transaction.
func captureMigration(t *testing.T, failOn string) ([]string, error) {
	t.Helper()
	migDriver.reset()
	db := openCaptureDB(t, "pg")
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	migDriver.pending = len(all)
	migDriver.failOn = failOn
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	migration := Migration{Version: 1, Name: "001_capture.sql", Path: "test/001_capture.sql", SQL: "create table captured (id int)"}
	applyErr := applyPostgresMigrations(t.Context(), conn, []Migration{migration})
	var steps []string
	for _, ev := range migDriver.events {
		switch {
		case ev.target != "pg":
		case strings.HasPrefix(ev.query, "begin") || ev.query == "commit" || ev.query == "rollback":
			steps = append(steps, ev.query)
		case ev.query == migration.SQL:
			steps = append(steps, "migration")
		case strings.HasPrefix(ev.query, "insert into schema_migrations"):
			steps = append(steps, "record")
		}
	}
	return steps, applyErr
}

func TestPostgresMigrationCommitsWithItsRecord(t *testing.T) {
	steps, err := captureMigration(t, "")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if want := []string{"begin read committed", "migration", "record", "commit"}; !slices.Equal(steps, want) {
		t.Fatalf("expected %v, got %v", want, steps)
	}
}

func TestPostgresMigrationRollsBackWhenItsRecordFails(t *testing.T) {
	steps, err := captureMigration(t, "insert into schema_migrations")
	if err == nil || !strings.Contains(err.Error(), "record test/001_capture.sql") {
		t.Fatalf("expected the record failure to be reported, got %v", err)
	}
	if want := []string{"begin read committed", "migration", "record", "rollback"}; !slices.Equal(steps, want) {
		t.Fatalf("expected %v, got %v", want, steps)
	}
}

func TestMigrationsAdvisoryLockSerializesPostgresAndClickHouse(t *testing.T) {
	migDriver.reset()
	pgDB := openCaptureDB(t, "pg")
	chDB := openCaptureDB(t, "ch")

	if err := ApplyAll(context.Background(), pgDB, true, chDB, true); err != nil {
		t.Fatalf("ApplyAll: %v", err)
	}

	lockIdx, pgDDLIdx, chDDLIdx, unlockIdx := -1, -1, -1, -1
	for i, ev := range migDriver.events {
		switch {
		case ev.target == "pg" && strings.Contains(ev.query, "pg_advisory_lock"):
			lockIdx = i
		case ev.target == "pg" && strings.Contains(ev.query, "create table if not exists schema_migrations"):
			pgDDLIdx = i
		case ev.target == "ch" && strings.Contains(ev.query, "create table if not exists schema_migrations"):
			chDDLIdx = i
		case ev.target == "pg" && strings.Contains(ev.query, "pg_advisory_unlock"):
			unlockIdx = i
		}
	}
	if lockIdx == -1 || pgDDLIdx == -1 || chDDLIdx == -1 || unlockIdx == -1 {
		t.Fatalf("missing expected migration lock/DDL sequence: lock=%d pg=%d ch=%d unlock=%d events=%+v",
			lockIdx, pgDDLIdx, chDDLIdx, unlockIdx, migDriver.events)
	}
	if !(lockIdx < pgDDLIdx && pgDDLIdx < chDDLIdx && chDDLIdx < unlockIdx) {
		t.Fatalf("expected pg_advisory_lock to span both PG and ClickHouse migrations: lock=%d pg=%d ch=%d unlock=%d",
			lockIdx, pgDDLIdx, chDDLIdx, unlockIdx)
	}
}

func TestClickHouseMigrationsRunWithoutTransactions(t *testing.T) {
	migDriver.reset()
	db := openCaptureDB(t, "ch")
	if err := Apply(context.Background(), db, ClickHouse); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, ev := range migDriver.events {
		if ev.query == "begin" {
			t.Fatal("ClickHouse migrations must not open a transaction")
		}
	}
}

// The dependency move is found by its descriptive name whatever number it has
// when slices merge.
func TestDependencyInventoryMigrationIsFoundByNameNotNumber(t *testing.T) {
	const name = "_move_dependencies_to_environment_inventory.sql"
	for _, tc := range []struct {
		prefix string
		all    []Migration
		want   int
	}{
		{"007", []Migration{{Name: "001_create.sql"}, {Name: "007" + name}, {Name: "008_after.sql"}}, 1},
		{"041", []Migration{{Name: "040_unrelated.sql"}, {Name: "041" + name}, {Name: "042_after.sql"}}, 1},
		{"123", []Migration{{Name: "122_before.sql"}, {Name: "040_other.sql"}, {Name: "123" + name}}, 2},
	} {
		if got := dependencyInventoryMigration(t, tc.all); got != tc.want {
			t.Errorf("prefix %s: found index %d, want %d", tc.prefix, got, tc.want)
		}
	}
}

func TestPostgresMigrationStepWithoutItsMigrationIsAnError(t *testing.T) {
	saved := postgresSteps
	t.Cleanup(func() { postgresSteps = saved })
	postgresSteps = map[string]Step{"renamed_away": func(context.Context, *sql.Tx) error { return nil }}
	if _, err := List(Postgres); err == nil || !strings.Contains(err.Error(), `"renamed_away"`) {
		t.Fatalf("expected an error naming the step whose migration is missing, got %v", err)
	}
}
