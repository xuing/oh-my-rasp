-- Deleting an application only stamps deleted_at, so a plain unique constraint
-- kept its name reserved forever. Names are unique among live applications.
CREATE UNIQUE INDEX IF NOT EXISTS idx_applications_organization_name_active
	ON applications (organization_id, name)
	WHERE deleted_at IS NULL;

ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_organization_id_name_key;
