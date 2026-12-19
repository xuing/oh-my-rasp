-- Browsing reads events from Postgres only, newest first with ties broken by
-- id compared byte by byte, so pages continue exactly where they stopped.
ALTER TABLE event_ingest_outbox
	ADD COLUMN IF NOT EXISTS purged_at TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS deleted_by_email TEXT;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_browse
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_recycle_bin
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NOT NULL AND purged_at IS NULL;

-- A purge marks its events and queues one job, in the same transaction. The
-- job deletes the events from analytics, again once no delivery that claimed
-- them before the mark can still land, and then clears their payload; the
-- rows stay as tombstones so a replayed batch cannot recreate them.
CREATE TABLE IF NOT EXISTS event_purges (
	id TEXT PRIMARY KEY,
	event_ids TEXT[] NOT NULL,
	purged_at TIMESTAMPTZ NOT NULL,
	due_at TIMESTAMPTZ NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	claimed_by TEXT,
	lease_until TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_event_purges_due ON event_purges (due_at);
