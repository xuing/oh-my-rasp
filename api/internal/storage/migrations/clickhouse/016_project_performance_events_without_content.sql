-- performance_events becomes a content-free projection like security_events
-- (015): what the agent overhead and policy performance datasets read, each
-- measure NULL when the event did not report it.
CREATE OR REPLACE TABLE performance_events (
	month UInt32,
	occurred_at Int64,
	application_id String,
	environment_id String,
	agent_id String,
	policy_id String,
	policy_version UInt32,
	cpu_overhead_pct Nullable(Float64),
	memory_overhead_bytes Nullable(Int64),
	hook_latency_p95_us Nullable(UInt64),
	rule_eval_p95_us Nullable(UInt64)
) ENGINE = MergeTree
PARTITION BY month
ORDER BY (application_id, environment_id, occurred_at, agent_id)
