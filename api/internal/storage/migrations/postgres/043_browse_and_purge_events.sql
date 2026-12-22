-- What the event list, the recycle bin and a purge need of the event table.
-- The table holds every event, so all that changes a stored event is in one
-- ALTER TABLE below: PostgreSQL then writes the table and its indexes once.

-- purged_at marks an event whose content is gone; its row stays, so that its
-- id is not accepted again.
--
-- Who recycled an event is recorded as they were then: their user id, email
-- and name, with no link to the user, so renaming or deleting the user changes
-- none of them. An event recycled before this migration names its deleter only
-- through deleted_by; take the email while the user still exists. This runs
-- before the rewrite, which drops the row versions an UPDATE leaves behind.
ALTER TABLE event_ingest_outbox
	DROP CONSTRAINT event_ingest_outbox_deleted_by_fkey,
	ADD COLUMN purged_at TIMESTAMPTZ,
	ADD COLUMN deleted_by_email TEXT,
	ADD COLUMN deleted_by_name TEXT;

UPDATE event_ingest_outbox e
SET deleted_by_email = u.email::text
FROM users u
WHERE e.deleted_by = u.id AND e.deleted_at IS NOT NULL;

-- Severity is read once, at ingest: severity holds what
-- control.NormalizeEventSeverity returns and reported_severity what the agent
-- sent. Events stored earlier kept one value (lowercased and trimmed by the
-- batch edge, as sent by the single-event edge). It becomes the reported one.
ALTER TABLE event_ingest_outbox RENAME COLUMN severity TO reported_severity;

ALTER TABLE event_ingest_outbox
	ALTER COLUMN reported_severity DROP NOT NULL,
	ALTER COLUMN reported_severity DROP DEFAULT,
	-- Read as the normalizer does, trimming the white space Go's
	-- strings.TrimSpace trims and folding A-Z only: COLLATE "C" keeps the
	-- database's locale out of it (a Turkish one lowers HIGH to hıgh). The
	-- expression only fills the column: it is dropped below, and ingest writes
	-- the column from then on.
	ADD COLUMN severity TEXT NOT NULL GENERATED ALWAYS AS (
		CASE lower(btrim(reported_severity, E' \t\n\u000B\f\r\u0085\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000') COLLATE "C")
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
		END) STORED,
	-- The address of the peer behind an event, for the filter and the search of
	-- the event list: what control.EventRequestOf reads from the attributes,
	-- which stay its only source, so a purge that empties them empties it too.
	-- Ingest keeps an address in one spelling of at most 39 characters.
	-- Anything else an agent reported is cut to 64, so that no reported text is
	-- too long for the index and fails the insert.
	ADD COLUMN remote_addr TEXT GENERATED ALWAYS AS (left(COALESCE(
		CASE jsonb_typeof(attributes->'request.remote_addr') WHEN 'string' THEN attributes->>'request.remote_addr' END,
		CASE jsonb_typeof(attributes#>'{request,remote_addr}') WHEN 'string' THEN attributes#>>'{request,remote_addr}' END
	), 64)) STORED,
	-- An event time is an instant from the first microsecond after 0001-01-01
	-- to the last before the year 10000 (control.EventTime), which ingest has
	-- enforced; rows stored before it are brought into that range.
	ALTER COLUMN occurred_at TYPE TIMESTAMPTZ
		USING LEAST(GREATEST(occurred_at, '0001-01-01 00:00:00.000001+00'), '9999-12-31 23:59:59.999999+00'),
	ADD CONSTRAINT event_ingest_outbox_occurred_at_is_event_time
		CHECK (occurred_at BETWEEN '0001-01-01 00:00:00.000001+00' AND '9999-12-31 23:59:59.999999+00'),
	-- Nothing is delivered to a second database any more: the marker and the
	-- leases of that delivery go, with their indexes.
	DROP COLUMN delivered_to_clickhouse_at,
	DROP COLUMN claimed_by,
	DROP COLUMN lease_until;

ALTER TABLE event_ingest_outbox
	ALTER COLUMN severity DROP EXPRESSION,
	ALTER COLUMN severity SET DEFAULT '';

-- Browsing reads events newest first with ties broken by id compared byte by
-- byte, so pages continue exactly where they stopped.
CREATE INDEX idx_event_ingest_outbox_browse
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NULL;

CREATE INDEX idx_event_ingest_outbox_recycle_bin
	ON event_ingest_outbox (application_id, occurred_at DESC, id COLLATE "C" DESC)
	WHERE deleted_at IS NOT NULL AND purged_at IS NULL;

-- One address is rare among events, so its events are read from here in the
-- list's order, for the live list and the recycle bin, in any application.
CREATE INDEX idx_event_ingest_outbox_remote_addr
	ON event_ingest_outbox (remote_addr, occurred_at DESC, id COLLATE "C" DESC)
	WHERE remote_addr IS NOT NULL AND purged_at IS NULL;
