-- A deleted alert rule stays as a row, so the deliveries it queued keep their
-- foreign key and their history; every read of rules skips deleted_at rows.
ALTER TABLE alert_rules
	ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

-- Rule severity is the label sent with notifications, and the API offers
-- info as well.
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_severity_check;
ALTER TABLE alert_rules
	ADD CONSTRAINT alert_rules_severity_check
	CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info'));
ALTER TABLE alert_deliveries DROP CONSTRAINT IF EXISTS alert_deliveries_severity_check;
ALTER TABLE alert_deliveries
	ADD CONSTRAINT alert_deliveries_severity_check
	CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info'));

-- Rules whose target is not an http(s) URL (the placeholder rules earlier
-- releases seeded) could only ever fail their deliveries. They stay listed,
-- with the target flagged, until someone fixes or deletes them.
UPDATE alert_rules SET enabled = false
WHERE enabled AND target !~* '^https?://';

-- Newest-first paging of deliveries, and the last delivery of each rule.
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_org_created_id
	ON alert_deliveries (organization_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_rule_created_id
	ON alert_deliveries (alert_rule_id, created_at DESC, id DESC);
