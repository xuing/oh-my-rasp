-- security_events becomes a projection of the Postgres events that holds no
-- event content, only what the detection latency dataset reads, with the
-- latency as a typed column (NULL when the event reported none). Postgres is
-- the record: the reconciler rebuilds each month partition from it, so the
-- table starts empty and every month is rebuilt once after the upgrade.
-- month (YYYYMM) and occurred_at (Unix microseconds) are computed by
-- control.EventTime, so no date arithmetic happens here.
CREATE OR REPLACE TABLE security_events (
	month UInt32,
	occurred_at Int64,
	application_id String,
	environment_id String,
	hook LowCardinality(String),
	latency_us Nullable(UInt64)
) ENGINE = MergeTree
PARTITION BY month
ORDER BY (application_id, environment_id, occurred_at)
