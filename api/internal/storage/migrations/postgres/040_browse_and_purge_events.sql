-- Browsing reads events from Postgres only, newest first with ties broken by
-- id compared byte by byte, so pages continue exactly where they stopped.
-- reported_severity keeps the severity as the agent sent it; severity keeps
-- what ingest stored before.
ALTER TABLE event_ingest_outbox
	ADD COLUMN IF NOT EXISTS purged_at TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS deleted_by_email TEXT,
	ADD COLUMN IF NOT EXISTS reported_severity TEXT;

-- An event recycled before this column existed names its deleter only through
-- deleted_by, which becomes NULL when that user is deleted; take the email now,
-- while the user still exists.
UPDATE event_ingest_outbox e
SET deleted_by_email = u.email::text
FROM users u
WHERE e.deleted_by = u.id AND e.deleted_at IS NOT NULL AND e.deleted_by_email IS NULL;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_browse
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_recycle_bin
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NOT NULL AND purged_at IS NULL;

-- A purge marks its events. If any of them may have reached analytics, it also
-- queues one job. The job deletes the events from analytics once right away
-- and again at final_at, after which no delivery that claimed them before the
-- mark can still land, and then clears their payload; the rows stay as
-- tombstones so a replayed batch cannot recreate them. due_at is when the job
-- runs next; claimed_by is the unique token of the run that holds it until
-- lease_until.
CREATE TABLE IF NOT EXISTS event_purges (
	id TEXT PRIMARY KEY,
	event_ids TEXT[] NOT NULL,
	due_at TIMESTAMPTZ NOT NULL,
	final_at TIMESTAMPTZ NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	claimed_by TEXT,
	lease_until TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_event_purges_due ON event_purges (due_at);
