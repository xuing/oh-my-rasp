-- Analytics holds only what a dataset reads (clickhouse/projection.go).
-- Nothing reads these. PostgreSQL keeps every hook and crash event, whose rows
-- here held messages and stack traces, and the dependency inventory.
-- rule_overhead_rollups_v2 replaced rule_overhead_rollups in 008.
DROP TABLE IF EXISTS hook_events, crash_events, dependency_observations, rule_overhead_rollups
