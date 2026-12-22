-- Analytics becomes a projection of event_ingest_outbox that converges to it
-- a month at a time, replacing per-event delivery. Every write that changes
-- what the projection reads (an insert, a purge, a deletion) bumps its
-- month's generation in its own transaction; the reconciler rebuilds a month
-- whose generation differs from projected_generation, the generation of the
-- snapshot analytics was last rebuilt from, and records the generation it
-- rebuilt only afterwards, so a write during a rebuild leaves the month to be
-- rebuilt again. Every month that holds events starts unprojected: the
-- analytics tables are recreated empty, and the reconciler fills them.
CREATE TABLE event_months (
	month DATE PRIMARY KEY CHECK (EXTRACT(DAY FROM month) = 1),
	generation BIGINT NOT NULL DEFAULT 1,
	projected_generation BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX idx_event_months_unprojected ON event_months (month)
	WHERE generation <> projected_generation;

INSERT INTO event_months (month)
SELECT DISTINCT date_trunc('month', occurred_at AT TIME ZONE 'UTC')::date FROM event_ingest_outbox;

-- A rebuild reads one month of unpurged events.
CREATE INDEX idx_event_ingest_outbox_month ON event_ingest_outbox (occurred_at)
	WHERE purged_at IS NULL;

-- An analytics cleanup is what a maintenance cleanup takes out of analytics
-- that has no record in event_ingest_outbox to be rebuilt from: the rule
-- overhead rollups before a cutoff, of one application or of every one (a
-- NULL application_id). The cleanup records it in the console transaction
-- that deletes its events, bumps their months and audits it; the reconciler
-- applies it to analytics and then deletes it. Applying one twice takes out
-- nothing more.
CREATE TABLE analytics_cleanups (
	id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	before TIMESTAMPTZ NOT NULL,
	application_id TEXT
);
