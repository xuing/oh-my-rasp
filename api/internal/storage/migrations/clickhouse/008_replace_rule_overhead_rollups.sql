CREATE TABLE IF NOT EXISTS rule_overhead_rollups_v2 (
	bucket_start DateTime64(3, 'UTC'),
	application_id String,
	environment_id String,
	policy_id String,
	policy_version UInt32,
	rule_id String,
	hook LowCardinality(String),
	executions SimpleAggregateFunction(sum, UInt64),
	blocked SimpleAggregateFunction(sum, UInt64),
	total_ns SimpleAggregateFunction(sum, UInt64),
	max_ns SimpleAggregateFunction(max, UInt64)
) ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(bucket_start)
ORDER BY (application_id, environment_id, policy_id, policy_version, rule_id, hook, bucket_start);
