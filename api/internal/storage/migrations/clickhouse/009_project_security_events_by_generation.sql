-- security_events, hook_events, performance_events and crash_events become a
-- projection of the Postgres event outbox keyed by event generation. A
-- delivery writes row_version 1; a purge writes a tombstone with the same key,
-- row_version 2 and is_deleted 1, which hides the data row under FINAL in
-- whichever order the two arrive, and a redelivery of the same generation
-- collapses into one row. The key holds only columns a purged Postgres row
-- keeps, so a tombstone can always be built. Replacing the table drops rows
-- from before the projection, which have no generation and may include purged
-- events; Postgres re-projects every event it still holds. A writer that names
-- no generation (a replica from before this change) fails the constraint
-- instead of landing a row no tombstone can reach.
CREATE OR REPLACE TABLE security_events (
	id String,
	type LowCardinality(String),
	application_id String,
	environment_id String,
	agent_id String,
	policy_id String,
	policy_version UInt32,
	hook LowCardinality(String),
	algorithm LowCardinality(String),
	algorithm_canonical String,
	severity LowCardinality(String),
	message String,
	attributes_json String,
	occurred_at DateTime64(3, 'UTC'),
	ingested_at DateTime64(3, 'UTC') DEFAULT now64(3),
	generation Int64,
	row_version UInt8,
	is_deleted UInt8,
	CONSTRAINT generation_assigned CHECK generation > 0
) ENGINE = ReplacingMergeTree(row_version, is_deleted)
PARTITION BY toYYYYMM(occurred_at)
ORDER BY (application_id, environment_id, occurred_at, generation)
