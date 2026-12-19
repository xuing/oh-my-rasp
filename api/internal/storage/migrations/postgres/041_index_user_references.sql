-- Deleting a user cascades to their sessions and clears deleted_by on the
-- events they recycled; without these indexes each of those is a scan, held
-- under the organization lock.
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_event_ingest_outbox_deleted_by ON event_ingest_outbox (deleted_by) WHERE deleted_by IS NOT NULL;
