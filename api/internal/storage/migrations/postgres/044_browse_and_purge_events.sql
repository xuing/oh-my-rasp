-- Browsing reads events from Postgres only, newest first with ties broken by
-- id compared byte by byte, so pages continue exactly where they stopped.
-- reported_severity keeps the severity as the agent sent it; severity keeps
-- what ingest stored before.
--
-- Analytics is a projection of this table keyed by generation: a number every
-- accepted row is given once, when it is inserted, and never changes (a
-- replayed id that ON CONFLICT DO NOTHING drops keeps the first row's). A
-- replay accepted after maintenance removed the row is a new generation, so
-- nothing done to the old one reaches it. projected_at marks a row whose
-- generation analytics has acknowledged; every row starts unprojected, which
-- re-projects existing events into the generation-keyed tables. The earlier
-- delivered_to_clickhouse_at marker is left to replicas that still write it.
-- projection_attempts counts the projections of the row that failed alone
-- (see analytics_writes.go).
ALTER TABLE event_ingest_outbox
	ADD COLUMN IF NOT EXISTS purged_at TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS deleted_by_email TEXT,
	ADD COLUMN IF NOT EXISTS reported_severity TEXT,
	ADD COLUMN IF NOT EXISTS generation BIGINT GENERATED ALWAYS AS IDENTITY,
	ADD COLUMN IF NOT EXISTS projected_at TIMESTAMPTZ,
	ADD COLUMN IF NOT EXISTS projection_attempts INTEGER NOT NULL DEFAULT 0;

-- Severity is read once, at ingest: severity holds what
-- control.NormalizeEventSeverity returns and reported_severity what the agent
-- sent. Events stored earlier kept one value (lowercased and trimmed by the
-- batch edge, as sent by the single-event edge); read it as the normalizer
-- does, trimming the white space Go's strings.TrimSpace trims.
UPDATE event_ingest_outbox
SET reported_severity = severity,
	severity = CASE lower(btrim(severity, E' \t\n\u000B\f\r\u0085\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000'))
		WHEN 'critical' THEN 'critical'
		WHEN 'debug' THEN 'info'
		WHEN 'error' THEN 'high'
		WHEN 'fatal' THEN 'critical'
		WHEN 'high' THEN 'high'
		WHEN 'info' THEN 'info'
		WHEN 'low' THEN 'low'
		WHEN 'medium' THEN 'medium'
		WHEN 'notice' THEN 'low'
		WHEN 'warn' THEN 'medium'
		WHEN 'warning' THEN 'medium'
		ELSE 'unknown'
	END
WHERE reported_severity IS NULL AND purged_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_event_ingest_outbox_generation ON event_ingest_outbox (generation);

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_projection
	ON event_ingest_outbox (ingested_at ASC, id)
	WHERE projected_at IS NULL AND purged_at IS NULL;

-- Who recycled an event is recorded as they were then: their user id and
-- email, with no link to the user, so renaming or deleting the user changes
-- neither. An event recycled before this migration names its deleter only
-- through deleted_by; take the email while the user still exists.
UPDATE event_ingest_outbox e
SET deleted_by_email = u.email::text
FROM users u
WHERE e.deleted_by = u.id AND e.deleted_at IS NOT NULL AND e.deleted_by_email IS NULL;

ALTER TABLE event_ingest_outbox DROP CONSTRAINT IF EXISTS event_ingest_outbox_deleted_by_fkey;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_browse
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_recycle_bin
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NOT NULL AND purged_at IS NULL;

-- A purged event owes analytics a retraction of its generation: a tombstone in
-- every analytics table that can hold the event, acknowledged, and then the
-- removal of the data rows the tombstone masks. A tombstone outranks the data
-- row it shares a key with whenever either arrives, so a retraction needs no
-- deadline and repeating it changes nothing. The row keeps the analytics key
-- the tombstone needs (columns a purge never clears), and the foreign key keeps
-- the event's own row, which keeps its id from being accepted again, for as
-- long as the retraction is owed. due_at is when it runs next; claimed_by is
-- the token of the run working on it until lease_until.
CREATE TABLE IF NOT EXISTS event_retractions (
	generation BIGINT PRIMARY KEY,
	event_id TEXT NOT NULL UNIQUE REFERENCES event_ingest_outbox(id),
	type TEXT NOT NULL,
	application_id TEXT NOT NULL,
	environment_id TEXT NOT NULL,
	occurred_at TIMESTAMPTZ NOT NULL,
	due_at TIMESTAMPTZ NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	claimed_by TEXT,
	lease_until TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_event_retractions_due ON event_retractions (due_at, generation);
