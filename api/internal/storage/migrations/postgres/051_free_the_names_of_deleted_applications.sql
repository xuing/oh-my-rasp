-- Deleting an application only stamps deleted_at, so its name stayed taken for
-- ever, and so did the names of its policies, which no read showed. A policy
-- now ends with its application and says so itself, and names are unique in the
-- installation among the applications and the policies that are left.
ALTER TABLE policies ADD COLUMN deleted_at TIMESTAMPTZ;

UPDATE policies p SET deleted_at = a.deleted_at
FROM applications a
WHERE a.id = p.application_id AND a.deleted_at IS NOT NULL;

CREATE UNIQUE INDEX idx_applications_name_active ON applications (name) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX idx_policies_name_active ON policies (name) WHERE deleted_at IS NULL;
