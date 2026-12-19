-- A rotation carries the version it read, so a stale dialog cannot replace a
-- secret another operator rotated meanwhile.
ALTER TABLE applications ADD COLUMN IF NOT EXISTS secret_version INTEGER NOT NULL DEFAULT 1 CHECK (secret_version >= 1);

-- Fleet counts of an application read its agents by application.
CREATE INDEX IF NOT EXISTS idx_agents_application ON agents (application_id);
