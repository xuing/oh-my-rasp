-- Keyed by event generation like security_events (009).
CREATE OR REPLACE TABLE hook_events (
	id String,
	application_id String,
	environment_id String,
	agent_id String,
	policy_id String,
	policy_version UInt32,
	hook LowCardinality(String),
	class_name String,
	method_name String,
	action LowCardinality(String),
	latency_us UInt64,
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
