-- The bootstrap organization, admin and default application are created
-- once, when the database is first initialized; this row records that it
-- happened, so a deleted bootstrap record stays deleted. Installations that
-- already have users were initialized before the row existed.
CREATE TABLE IF NOT EXISTS installation_state (
	id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
	initialized_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO installation_state (id)
SELECT TRUE WHERE EXISTS (SELECT 1 FROM users)
ON CONFLICT (id) DO NOTHING;
