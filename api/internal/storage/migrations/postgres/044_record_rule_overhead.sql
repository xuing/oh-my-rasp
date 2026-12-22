-- What each detection rule cost, as agents report it: a row per minute of an
-- application's environment, policy version, rule and hook, which every
-- report of that minute adds to. A cleanup of events takes the rows from
-- before its cutoff. The key leads with the time, which every read and
-- cleanup is bounded by.
--
-- The counts are NUMERIC so that no sum of what agents report can overflow
-- and refuse the next report.
CREATE TABLE rule_overhead_rollups (
	bucket_start TIMESTAMPTZ NOT NULL,
	application_id TEXT NOT NULL,
	environment_id TEXT NOT NULL,
	policy_id TEXT NOT NULL,
	policy_version INTEGER NOT NULL,
	rule_id TEXT NOT NULL,
	hook TEXT NOT NULL,
	executions NUMERIC NOT NULL,
	blocked NUMERIC NOT NULL,
	total_ns NUMERIC NOT NULL,
	max_ns BIGINT NOT NULL,
	PRIMARY KEY (bucket_start, application_id, environment_id, policy_id, policy_version, rule_id, hook)
);
