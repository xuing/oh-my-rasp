-- A deleted alert rule stays as a row, so the deliveries it queued keep their
-- foreign key and their history; every read of rules skips deleted_at rows.
-- Its activation goes up by one whenever it stops being active (disabled or
-- deleted), and a delivery may be sent only while the rule is still in the
-- activation that queued it.
ALTER TABLE alert_rules
	ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS activation BIGINT NOT NULL DEFAULT 1;

-- A condition this version stores starts with v2: and quotes its values.
-- Earlier versions stored any text, so one of theirs may start with v2: too,
-- and it must keep the meaning it had. Every rule stored so far, and any an
-- earlier replica inserts during the upgrade, takes the default and reads its
-- condition as legacy text; this version states the column on every write.
ALTER TABLE alert_rules
	ADD COLUMN IF NOT EXISTS legacy_condition BOOLEAN NOT NULL DEFAULT true;

-- Cancelling a rule's queued deliveries is a status of its own, and a worker
-- marks a delivery as dispatching right before it sends, which no cancellation
-- can recall. A delivery records the activation and the owner (the rule's
-- application, NULL for an organization-wide rule) of the rule that queued it;
-- deliveries recorded before have an unknown owner and count as
-- organization-wide. Existing rows take the column defaults, which are then
-- dropped so every new delivery states both. The new checks are added NOT
-- VALID, which takes no table scan while this transaction holds the table; the
-- next migration validates them without blocking writes.
ALTER TABLE alert_deliveries
	ADD COLUMN IF NOT EXISTS dispatching_at TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS rule_activation BIGINT NOT NULL DEFAULT 1,
	ADD COLUMN IF NOT EXISTS rule_application_id TEXT,
	ADD COLUMN IF NOT EXISTS ownership_known BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE alert_deliveries
	ALTER COLUMN rule_activation DROP DEFAULT,
	ALTER COLUMN ownership_known DROP DEFAULT;

-- The delivery worker now words its errors for readers who may not see the
-- target and records them in sanitized_last_error, emptying last_error. What
-- last_error holds, every error recorded so far and any an earlier replica
-- records during the upgrade, can hold the whole target URL and stays
-- untrusted.
ALTER TABLE alert_deliveries
	ADD COLUMN IF NOT EXISTS sanitized_last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_deliveries DROP CONSTRAINT IF EXISTS alert_deliveries_status_check;
ALTER TABLE alert_deliveries
	ADD CONSTRAINT alert_deliveries_status_check
	CHECK (status IN ('queued', 'delivered', 'failed', 'cancelled')) NOT VALID;
ALTER TABLE alert_deliveries DROP CONSTRAINT IF EXISTS alert_deliveries_ownership_check;
ALTER TABLE alert_deliveries
	ADD CONSTRAINT alert_deliveries_ownership_check
	CHECK (ownership_known OR rule_application_id IS NULL) NOT VALID;

-- Rules whose target is not an http(s) URL (the placeholder rules earlier
-- releases seeded) could only ever fail their deliveries. They stay listed,
-- with the target flagged, until someone fixes or deletes them.
UPDATE alert_rules SET enabled = false WHERE enabled AND target !~* '^https?://';

-- A queued delivery of a disabled rule was queued in an activation that has
-- ended, so it is cancelled, as disabling through the API does, and enabling
-- the rule again does not bring it back.
UPDATE alert_rules SET activation = activation + 1 WHERE NOT enabled;
UPDATE alert_deliveries d
SET status = 'cancelled', claimed_by = NULL, lease_until = NULL, next_attempt_at = NULL, dispatching_at = NULL
FROM alert_rules r
WHERE r.id = d.alert_rule_id AND NOT r.enabled AND d.status = 'queued';

-- Newest-first paging of deliveries, and the last delivery of each rule.
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_org_created_id
	ON alert_deliveries (organization_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_rule_created_id
	ON alert_deliveries (alert_rule_id, created_at DESC, id DESC);
