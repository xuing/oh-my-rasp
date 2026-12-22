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

-- Migration 036 added attempt_count beside attempts, and every read since took
-- the larger. attempts holds it alone now.
UPDATE alert_deliveries SET attempts = attempt_count WHERE attempt_count > attempts;
ALTER TABLE alert_deliveries
	DROP COLUMN attempt_count,
	-- Cancelling a rule's queued deliveries is a status of its own; a delivery
	-- a worker has dispatched is in flight while its lease lasts, and no
	-- cancellation can recall it.
	DROP CONSTRAINT alert_deliveries_status_check,
	ADD CONSTRAINT alert_deliveries_status_check
		CHECK (status IN ('queued', 'delivered', 'failed', 'cancelled')),
	-- A delivery records the activation and the owner (the rule's application,
	-- NULL for an organization-wide rule) of the rule that queued it;
	-- deliveries recorded before have an unknown owner and count as
	-- organization-wide. Existing rows take the column defaults, which are
	-- dropped below so every new delivery states both.
	ADD COLUMN rule_activation BIGINT NOT NULL DEFAULT 1,
	ADD COLUMN rule_application_id TEXT,
	ADD COLUMN ownership_known BOOLEAN NOT NULL DEFAULT false,
	ADD CONSTRAINT alert_deliveries_ownership_check
		CHECK (ownership_known OR rule_application_id IS NULL),
	-- The delivery worker now words its errors for readers who may not see the
	-- target and records them here, emptying last_error. What last_error holds,
	-- every error recorded so far and any an earlier replica records during the
	-- upgrade, can hold the whole target URL and stays untrusted.
	ADD COLUMN sanitized_last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_deliveries
	ALTER COLUMN rule_activation DROP DEFAULT,
	ALTER COLUMN ownership_known DROP DEFAULT;

-- Rules whose target is not an http(s) URL (the placeholder rules earlier
-- releases seeded) could only ever fail their deliveries. They stay listed,
-- with the target flagged, until someone fixes or deletes them.
UPDATE alert_rules SET enabled = false WHERE enabled AND target !~* '^https?://';

-- A queued delivery of a disabled rule was queued in an activation that has
-- ended, so it is cancelled, as disabling through the API does, and enabling
-- the rule again does not bring it back.
UPDATE alert_rules SET activation = activation + 1 WHERE NOT enabled;
UPDATE alert_deliveries d
SET status = 'cancelled', claimed_by = NULL, lease_until = NULL, next_attempt_at = NULL
FROM alert_rules r
WHERE r.id = d.alert_rule_id AND NOT r.enabled AND d.status = 'queued';

-- Newest-first paging of deliveries, and the last delivery of each rule.
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created_id
	ON alert_deliveries (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_rule_created_id
	ON alert_deliveries (alert_rule_id, created_at DESC, id DESC);
