-- Analytics becomes a projection of event_ingest_outbox that converges to it
-- a month at a time, replacing per-event delivery and retraction. Every write
-- that changes what the projection reads (an insert, a purge, a deletion)
-- bumps its month's generation in its own transaction; the reconciler rebuilds
-- a month whose generation differs from projected_generation, the generation
-- of the snapshot analytics was last rebuilt from, and records the generation
-- it rebuilt only afterwards, so a write during a rebuild leaves the month to
-- be rebuilt again. Every month that holds events starts unprojected: the
-- analytics tables were recreated empty, and the reconciler fills them.
CREATE TABLE IF NOT EXISTS event_months (
	month DATE PRIMARY KEY CHECK (EXTRACT(DAY FROM month) = 1),
	generation BIGINT NOT NULL DEFAULT 1,
	projected_generation BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_event_months_unprojected ON event_months (month)
	WHERE generation <> projected_generation;

-- An event time is an instant from the first microsecond after 0001-01-01 to
-- the last before the year 10000 (control.EventTime), which ingest has
-- enforced; rows stored before it are brought into that range.
UPDATE event_ingest_outbox
SET occurred_at = LEAST(GREATEST(occurred_at, '0001-01-01 00:00:00.000001+00'), '9999-12-31 23:59:59.999999+00')
WHERE occurred_at < '0001-01-01 00:00:00.000001+00' OR occurred_at > '9999-12-31 23:59:59.999999+00';

ALTER TABLE event_ingest_outbox ADD CONSTRAINT event_ingest_outbox_occurred_at_is_event_time
	CHECK (occurred_at BETWEEN '0001-01-01 00:00:00.000001+00' AND '9999-12-31 23:59:59.999999+00');

INSERT INTO event_months (month)
SELECT DISTINCT date_trunc('month', occurred_at AT TIME ZONE 'UTC')::date FROM event_ingest_outbox
ON CONFLICT (month) DO NOTHING;

-- A rebuild reads one month of unpurged events.
CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_month ON event_ingest_outbox (occurred_at)
	WHERE purged_at IS NULL;

-- Retractions, delivery claims and markers, and generations served the
-- per-event protocol this replaces.
DROP TABLE IF EXISTS event_retractions;

ALTER TABLE event_ingest_outbox
	DROP COLUMN IF EXISTS generation,
	DROP COLUMN IF EXISTS projected_at,
	DROP COLUMN IF EXISTS projection_attempts,
	DROP COLUMN IF EXISTS claimed_by,
	DROP COLUMN IF EXISTS lease_until,
	DROP COLUMN IF EXISTS delivered_to_clickhouse_at;

-- An analytics cleanup is what a maintenance cleanup takes out of analytics
-- that has no record in event_ingest_outbox to be rebuilt from: the rule
-- overhead rollups before a cutoff, of one application or of every one (a
-- NULL application_id). The cleanup records it in the console transaction
-- that deletes its events, bumps their months and audits it; the reconciler
-- applies it to analytics and then deletes it. Applying one twice takes out
-- nothing more.
CREATE TABLE IF NOT EXISTS analytics_cleanups (
	id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	before TIMESTAMPTZ NOT NULL,
	application_id TEXT
);
