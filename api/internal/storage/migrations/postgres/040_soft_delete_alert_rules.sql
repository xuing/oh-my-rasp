-- A deleted alert rule stays as a row, so the deliveries it queued keep their
-- foreign key and their history; every read of rules skips deleted_at rows.
ALTER TABLE alert_rules
	ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

-- Cancelling a rule's queued deliveries is a status of its own, and a worker
-- marks a delivery as dispatching right before it sends, which no cancellation
-- can recall. The widened check is added NOT VALID, which takes no table scan
-- while this transaction holds the table; the next migration validates it
-- without blocking writes.
ALTER TABLE alert_deliveries
	ADD COLUMN IF NOT EXISTS dispatching_at TIMESTAMPTZ;
ALTER TABLE alert_deliveries DROP CONSTRAINT IF EXISTS alert_deliveries_status_check;
ALTER TABLE alert_deliveries
	ADD CONSTRAINT alert_deliveries_status_check
	CHECK (status IN ('queued', 'delivered', 'failed', 'cancelled')) NOT VALID;

-- Rules whose target is not an http(s) URL (the placeholder rules earlier
-- releases seeded) could only ever fail their deliveries. They stay listed,
-- with the target flagged, until someone fixes or deletes them. Disabling a
-- rule cancels what it had queued, as the API does, so the worker does not
-- try them.
WITH disabled AS (
	UPDATE alert_rules SET enabled = false
	WHERE enabled AND target !~* '^https?://'
	RETURNING id
)
UPDATE alert_deliveries
SET status = 'cancelled', claimed_by = NULL, lease_until = NULL, next_attempt_at = NULL, dispatching_at = NULL
WHERE status = 'queued' AND alert_rule_id IN (SELECT id FROM disabled);

-- Newest-first paging of deliveries, and the last delivery of each rule.
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_org_created_id
	ON alert_deliveries (organization_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_rule_created_id
	ON alert_deliveries (alert_rule_id, created_at DESC, id DESC);
