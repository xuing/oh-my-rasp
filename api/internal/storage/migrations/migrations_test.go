package migrations

import (
	"context"
	"database/sql"
	"strings"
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

func TestPostgresConversionWithoutItsMigrationIsAnError(t *testing.T) {
	saved := postgresConversions
	t.Cleanup(func() { postgresConversions = saved })
	postgresConversions = map[string]conversion{"renamed_away": {step: func(context.Context, *sql.Tx) error { return nil }}}
	if _, err := List(Postgres); err == nil || !strings.Contains(err.Error(), `"renamed_away"`) {
		t.Fatalf("expected an error naming the conversion whose migration is missing, got %v", err)
	}
}
