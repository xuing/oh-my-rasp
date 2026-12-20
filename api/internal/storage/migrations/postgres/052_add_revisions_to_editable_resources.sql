-- Every resource the console edits carries a revision. An edit names the
-- revision it was prepared against and is refused when the resource has moved
-- on, so two administrators cannot silently overwrite each other. Only console
-- edits advance it: a sign-in, a heartbeat or an agent's report never does.
ALTER TABLE users ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE applications ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE environments ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE agents ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE policies ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE alert_rules ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
ALTER TABLE installation_settings ADD COLUMN revision BIGINT NOT NULL DEFAULT 1;
