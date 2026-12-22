-- The bootstrap organization, admin and default application are created
-- once, when the database is first initialized; this row records that it
-- happened, so a deleted bootstrap record stays deleted. An installation that
-- already holds any data was initialized before the row existed, even if every
-- user has since been deleted; the first start must not recreate the admin.
-- Every other table has a mandatory foreign key chain to one of these, except
-- event_ingest_outbox, which holds events with no foreign keys at all.
-- assignment_revision counts the changes of policy assignments.
CREATE TABLE IF NOT EXISTS installation_state (
	id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
	initialized_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	assignment_revision BIGINT NOT NULL DEFAULT 0
);

INSERT INTO installation_state (id)
SELECT TRUE WHERE EXISTS (SELECT 1 FROM users)
	OR EXISTS (SELECT 1 FROM organizations)
	OR EXISTS (SELECT 1 FROM applications)
	OR EXISTS (SELECT 1 FROM policies)
	OR EXISTS (SELECT 1 FROM system_settings)
	OR EXISTS (SELECT 1 FROM audit_logs)
	OR EXISTS (SELECT 1 FROM event_ingest_outbox)
ON CONFLICT (id) DO NOTHING;
