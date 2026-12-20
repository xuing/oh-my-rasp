-- Nothing reads crash_events, whose rows held messages and stack traces:
-- analytics holds only what a dataset reads (clickhouse/projection.go).
-- Postgres keeps every crash event.
DROP TABLE IF EXISTS crash_events
