-- The overview counts attacks and errors in a time window, recycle bin
-- included. The existing time index covers only rows that are not deleted.
CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_type_time
	ON event_ingest_outbox (type, occurred_at);
