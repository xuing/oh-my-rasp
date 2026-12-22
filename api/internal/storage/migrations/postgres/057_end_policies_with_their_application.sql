-- Deleting an application left its policies behind: no read showed them, yet
-- their names stayed taken for ever. A policy now ends with its application
-- and says so itself, and names are unique among the policies that are left.
ALTER TABLE policies ADD COLUMN deleted_at TIMESTAMPTZ;

UPDATE policies p SET deleted_at = a.deleted_at
FROM applications a
WHERE a.id = p.application_id AND a.deleted_at IS NOT NULL;

ALTER TABLE policies DROP CONSTRAINT policies_name_key;
CREATE UNIQUE INDEX idx_policies_name_active ON policies (name) WHERE deleted_at IS NULL;
