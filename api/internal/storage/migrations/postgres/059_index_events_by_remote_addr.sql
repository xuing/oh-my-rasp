-- The address of the peer behind an event, for the filter and the search of the
-- event list: what control.EventRequestOf reads from the attributes, which
-- stay its only source, so a purge that empties them empties it too. Ingest
-- keeps an address in one spelling of at most 39 characters. Anything else an
-- agent reported is cut to 64, so that no reported text is too long for the
-- index and fails the insert.
ALTER TABLE event_ingest_outbox ADD COLUMN IF NOT EXISTS remote_addr TEXT GENERATED ALWAYS AS (left(COALESCE(
	CASE jsonb_typeof(attributes->'request.remote_addr') WHEN 'string' THEN attributes->>'request.remote_addr' END,
	CASE jsonb_typeof(attributes#>'{request,remote_addr}') WHEN 'string' THEN attributes#>>'{request,remote_addr}' END
), 64)) STORED;

-- One address is rare among events, so its events are read from here in the
-- list's order, for the live list and the recycle bin, in any application.
CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_remote_addr
	ON event_ingest_outbox (remote_addr, occurred_at DESC, id COLLATE "C" DESC)
	WHERE remote_addr IS NOT NULL AND purged_at IS NULL;
