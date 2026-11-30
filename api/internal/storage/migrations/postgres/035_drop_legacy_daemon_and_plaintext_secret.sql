DROP TABLE IF EXISTS daemon_workloads;
DROP TABLE IF EXISTS daemon_settings;

ALTER TABLE applications
  DROP COLUMN IF EXISTS agent_secret_value;
