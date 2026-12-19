-- Deleting a user cascades to their sessions; without this index the cascade
-- is a scan, held under the organization lock.
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);
