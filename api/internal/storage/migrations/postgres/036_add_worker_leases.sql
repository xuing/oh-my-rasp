ALTER TABLE alert_deliveries
	ADD COLUMN IF NOT EXISTS claimed_by TEXT,
	ADD COLUMN IF NOT EXISTS lease_until TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS attempt_count INT NOT NULL DEFAULT 0,
	ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ;

UPDATE alert_deliveries
SET attempt_count = attempts
WHERE attempt_count = 0 AND attempts > 0;

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_claimable
	ON alert_deliveries (organization_id, created_at ASC)
	WHERE status = 'queued';

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_lease_retry
	ON alert_deliveries (organization_id, next_attempt_at, lease_until)
	WHERE status = 'queued';

ALTER TABLE event_ingest_outbox
	ADD COLUMN IF NOT EXISTS claimed_by TEXT,
	ADD COLUMN IF NOT EXISTS lease_until TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_claimable
	ON event_ingest_outbox (ingested_at ASC, lease_until)
	WHERE delivered_to_clickhouse_at IS NULL;
