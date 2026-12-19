-- Policy assignments replace the policy pointers of organizations,
-- applications and environments, the copy each agent kept of them, and the
-- rollout state of policy versions. Every assignment change is a row; the
-- current row of a scope has no superseded_at, and the organization's
-- assignment_revision counts the changes.

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS assignment_revision BIGINT NOT NULL DEFAULT 0;

-- Versions are immutable. rules_digest identifies a version's rules so the
-- same rules submitted again find it; versions from before are digested the
-- first time their policy gets a version.
ALTER TABLE policy_versions
	ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS rules_digest TEXT;

-- The author of a version stays named after the account is deleted, like the
-- author of an assignment.
ALTER TABLE policy_versions DROP CONSTRAINT IF EXISTS policy_versions_created_by_fkey;

CREATE TABLE IF NOT EXISTS policy_assignments (
	id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
	revision BIGINT NOT NULL,
	scope_kind TEXT NOT NULL CHECK (scope_kind IN ('organization', 'application', 'environment')),
	scope_key TEXT NOT NULL,
	application_id TEXT REFERENCES applications(id) ON DELETE CASCADE,
	environment_id TEXT REFERENCES environments(id) ON DELETE CASCADE,
	policy_id TEXT,
	policy_version INTEGER,
	canary_percent INTEGER CHECK (canary_percent BETWEEN 1 AND 100),
	baseline_policy_id TEXT,
	baseline_policy_version INTEGER,
	restored_from TEXT REFERENCES policy_assignments(id) ON DELETE SET NULL,
	created_by TEXT,
	created_at TIMESTAMPTZ NOT NULL,
	superseded_at TIMESTAMPTZ,
	UNIQUE (organization_id, revision),
	FOREIGN KEY (policy_id, policy_version) REFERENCES policy_versions(policy_id, version) ON DELETE RESTRICT,
	FOREIGN KEY (baseline_policy_id, baseline_policy_version) REFERENCES policy_versions(policy_id, version) ON DELETE RESTRICT,
	CONSTRAINT policy_assignments_target_check CHECK (
		(policy_id IS NULL) = (policy_version IS NULL) AND (policy_id IS NULL) = (canary_percent IS NULL)),
	CONSTRAINT policy_assignments_baseline_check CHECK (
		(baseline_policy_id IS NULL) = (baseline_policy_version IS NULL)
		AND (baseline_policy_id IS NOT NULL) = (canary_percent IS NOT NULL AND canary_percent < 100)),
	CONSTRAINT policy_assignments_scope_check CHECK (
		(scope_kind = 'organization' AND application_id IS NULL AND environment_id IS NULL AND scope_key = 'organization')
		OR (scope_kind = 'application' AND application_id IS NOT NULL AND environment_id IS NULL AND scope_key = 'application:' || application_id)
		OR (scope_kind = 'environment' AND application_id IS NOT NULL AND environment_id IS NOT NULL AND scope_key = 'environment:' || environment_id))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_assignments_current
	ON policy_assignments (organization_id, scope_key)
	WHERE superseded_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_policy_assignments_history
	ON policy_assignments (organization_id, scope_key, revision DESC);

-- Each pointer of a live scope whose version exists becomes one full
-- assignment. A canary loses its percentage: the new model has no canary
-- without the baseline it started from, which pointers never recorded.
CREATE TEMPORARY TABLE policy_pointers ON COMMIT DROP AS
SELECT p.*,
	p.policy_id IS NOT NULL AND p.live AND v.policy_id IS NOT NULL AS carried,
	v.status AS version_status,
	v.canary_percent AS version_canary_percent,
	row_number() OVER (PARTITION BY p.organization_id ORDER BY p.rank, p.scope_key) AS position
FROM (
	SELECT o.id AS organization_id, 'organization' AS scope_kind, 'organization' AS scope_key,
		NULL::text AS application_id, NULL::text AS environment_id, o.policy_id, o.policy_version, true AS live, 0 AS rank
	FROM organizations o
	WHERE o.policy_id IS NOT NULL
	UNION ALL
	SELECT a.organization_id, 'application', 'application:' || a.id, a.id, NULL, a.policy_id, a.policy_version, a.deleted_at IS NULL, 1
	FROM applications a
	WHERE a.policy_id IS NOT NULL
	UNION ALL
	SELECT a.organization_id, 'environment', 'environment:' || e.id, a.id, e.id, e.policy_id, e.policy_version, a.deleted_at IS NULL, 2
	FROM environments e
	JOIN applications a ON a.id = e.application_id
	WHERE e.policy_id IS NOT NULL
) p
LEFT JOIN policy_versions v ON v.policy_id = p.policy_id AND v.version = p.policy_version;

INSERT INTO policy_assignments (id, organization_id, revision, scope_kind, scope_key, application_id, environment_id,
	policy_id, policy_version, canary_percent, created_at)
SELECT 'pas_' || substr(md5(random()::text || clock_timestamp()::text || scope_key), 1, 16), organization_id,
	row_number() OVER (PARTITION BY organization_id ORDER BY position), scope_kind, scope_key, application_id, environment_id,
	policy_id, policy_version, 100, now()
FROM policy_pointers
WHERE carried;

UPDATE organizations o
SET assignment_revision = counted.revisions
FROM (SELECT organization_id, max(revision) AS revisions FROM policy_assignments GROUP BY organization_id) counted
WHERE counted.organization_id = o.id;

INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at)
SELECT 'aud_' || substr(md5(random()::text || clock_timestamp()::text || p.scope_key), 1, 16), NULL,
	CASE WHEN p.carried THEN 'policy.assignment.migrate' ELSE 'policy.assignment.migrate_skip' END,
	COALESCE(a.id, p.scope_key),
	jsonb_build_object('scope', p.scope_key, 'policy_id', p.policy_id, 'version', p.policy_version, 'note',
		CASE
			WHEN NOT p.live THEN 'The scope was deleted, so its policy was not carried over.'
			WHEN NOT p.carried THEN 'The assigned policy version no longer exists, so nothing was carried over.'
			ELSE 'A canary of ' || p.version_canary_percent || '% now covers every agent of the scope.'
		END),
	now()
FROM policy_pointers p
LEFT JOIN policy_assignments a ON a.scope_key = p.scope_key AND a.organization_id = p.organization_id
WHERE NOT p.carried OR p.version_status = 'canary' OR p.version_canary_percent BETWEEN 1 AND 99;

ALTER TABLE organizations DROP COLUMN IF EXISTS policy_id, DROP COLUMN IF EXISTS policy_version;
ALTER TABLE applications DROP COLUMN IF EXISTS policy_id, DROP COLUMN IF EXISTS policy_version;
ALTER TABLE environments DROP COLUMN IF EXISTS policy_id, DROP COLUMN IF EXISTS policy_version;
ALTER TABLE agents DROP COLUMN IF EXISTS policy_id, DROP COLUMN IF EXISTS policy_version;
ALTER TABLE policy_versions
	DROP COLUMN IF EXISTS status,
	DROP COLUMN IF EXISTS canary_percent,
	DROP COLUMN IF EXISTS published_at;
