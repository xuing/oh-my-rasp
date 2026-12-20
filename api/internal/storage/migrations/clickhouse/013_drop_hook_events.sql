-- Nothing reads hook_events: analytics holds only what a dataset reads
-- (clickhouse/projection.go). Postgres keeps every hook event.
DROP TABLE IF EXISTS hook_events
