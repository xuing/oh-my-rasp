-- Policy assignments replace the policy pointers of organizations,
-- applications and environments, the copy each agent kept of them, and the
-- rollout state of policy versions. Every assignment change is a row; the
-- current row of a scope has no superseded_at, and the organization's
-- assignment_revision counts the changes.

-- The locks keep every other writer out between the copy and the drops
-- below, so nothing lands in what is copied away. They do not fence off old
-- API replicas: once this commits, their writes that name a dropped column
-- fail, but compatible ones (a policy created without a version, an agent
-- deleted) still commit, and an old rollback, which locks policy_versions
-- before these tables, can deadlock with this statement. Old replicas are
-- stopped before the upgrade.
LOCK TABLE organizations, applications, environments, agents, policies, policy_versions IN ACCESS EXCLUSIVE MODE;

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS assignment_revision BIGINT NOT NULL DEFAULT 0;

-- Versions are immutable. rules_digest identifies a version's rules so the
-- same rules submitted again find it; versions from before are digested the
-- first time their policy gets a version.
ALTER TABLE policy_versions
	ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS rules_digest TEXT;

-- A version's rule count without reading its rules, for the checks that only
-- need to know whether a version is empty. It is filled below in the same
-- pass as the authors' emails: a stored generated column would rewrite the
-- whole table and its indexes under the locks above, twice as long on a
-- measured history of 10,000 versions.
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS rule_count INTEGER;

-- The agents' canary bucket, FNV-1a 32-bit over the UTF-8 bytes of the id
-- modulo 100, so a count of the agents inside a canary can be made where the
-- agents are. control.CanaryBucket is the same function.
CREATE OR REPLACE FUNCTION ohmyrasp_canary_bucket(agent_id TEXT) RETURNS INTEGER
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
	hash BIGINT := 2166136261;
	octets BYTEA := convert_to(agent_id, 'UTF8');
BEGIN
	FOR i IN 0 .. length(octets) - 1 LOOP
		hash := ((hash # get_byte(octets, i)) * 16777619) & 4294967295;
	END LOOP;
	RETURN (hash % 100)::integer;
END
$$;

-- A heartbeat reports its status as sent; what it means is derived from it,
-- as control.NormalizedStatus does: ASCII whitespace trimmed (\013 is the
-- vertical tab) and ASCII case folded, whatever the database's locale.
ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_status_check;
ALTER TABLE agents ADD CONSTRAINT agents_status_check
	CHECK (lower(btrim(status, E' \t\r\n\f\013') COLLATE "C") IN ('online', 'offline', 'degraded', 'disabled'));

-- Agents carry keys Go derives from them (control.AgentSearchKey,
-- AgentSortKey and VersionKey), so the database searches, orders and
-- classifies agents byte for byte as Go does, whatever its locale. The store
-- writes them with every agent and fills them for agents stored before.
ALTER TABLE agents
	ADD COLUMN IF NOT EXISTS search_key TEXT,
	ADD COLUMN IF NOT EXISTS sort_key TEXT,
	ADD COLUMN IF NOT EXISTS version_key TEXT;

-- A runtime state is stored in the one form the store writes: what Go reads
-- from it, written back. Only members Go knows are kept, without their zero
-- values, and a state that reports nothing, or that Go cannot read because a
-- member has the wrong type, is removed, so the agent views' SQL and Go read
-- every stored state alike.
CREATE FUNCTION pg_temp.canonical_runtime_state(state jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
	SELECT NULLIF(CASE
		WHEN jsonb_typeof(state) IS DISTINCT FROM 'object' THEN '{}'::jsonb
		WHEN EXISTS (
			SELECT 1 FROM jsonb_each(state) m
			WHERE jsonb_typeof(m.value) <> 'null' AND CASE
				WHEN m.key IN ('mode', 'outside_request', 'installed_policy_id', 'agent_line', 'java_version', 'daemon_version')
					THEN jsonb_typeof(m.value) <> 'string'
				WHEN m.key IN ('installed_policy_version', 'hook_misses_count', 'hook_misses_suppressed')
					THEN CASE WHEN jsonb_typeof(m.value) <> 'number' OR m.value::text !~ '^-?[0-9]+$' THEN true
						ELSE m.value::text::numeric NOT BETWEEN -9223372036854775808 AND 9223372036854775807 END
				WHEN m.key = 'control_write_refused' THEN jsonb_typeof(m.value) <> 'boolean'
				ELSE false
			END) THEN '{}'::jsonb
		ELSE jsonb_strip_nulls(jsonb_build_object(
			'mode', NULLIF(state->>'mode', ''),
			'outside_request', NULLIF(state->>'outside_request', ''),
			'installed_policy_id', NULLIF(state->>'installed_policy_id', ''),
			'installed_policy_version', NULLIF((state->>'installed_policy_version')::bigint, 0),
			'control_write_refused', (state->>'control_write_refused')::boolean,
			'hook_misses_count', (state->>'hook_misses_count')::bigint,
			'hook_misses_suppressed', (state->>'hook_misses_suppressed')::bigint,
			'agent_line', NULLIF(state->>'agent_line', ''),
			'java_version', NULLIF(state->>'java_version', ''),
			'daemon_version', NULLIF(state->>'daemon_version', '')))
	END, '{}'::jsonb)
$$;

UPDATE agents
SET labels = CASE WHEN pg_temp.canonical_runtime_state(labels->'runtime_state') IS NULL THEN labels - 'runtime_state'
	ELSE jsonb_set(labels, '{runtime_state}', pg_temp.canonical_runtime_state(labels->'runtime_state')) END
WHERE labels ? 'runtime_state' AND labels->'runtime_state' IS DISTINCT FROM pg_temp.canonical_runtime_state(labels->'runtime_state');

DROP FUNCTION pg_temp.canonical_runtime_state(jsonb);

-- Authors are recorded as they were when they wrote: the user id and the
-- email it had, with no foreign key, so changing or deleting the account
-- leaves history as it was.
ALTER TABLE policy_versions DROP CONSTRAINT IF EXISTS policy_versions_created_by_fkey;
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS created_by_email TEXT;
UPDATE policy_versions v SET
	rule_count = CASE WHEN jsonb_typeof(rules) = 'array' THEN jsonb_array_length(rules) ELSE 0 END,
	created_by_email = (SELECT u.email FROM users u WHERE u.id = v.created_by);
-- Every row was just counted, so the check holds for them without reading
-- every rules document again; it holds every version written after.
ALTER TABLE policy_versions ALTER COLUMN rule_count SET NOT NULL;
ALTER TABLE policy_versions ADD CONSTRAINT policy_versions_rule_count_check
	CHECK (rule_count = CASE WHEN jsonb_typeof(rules) = 'array' THEN jsonb_array_length(rules) ELSE 0 END) NOT VALID;

CREATE TABLE IF NOT EXISTS policy_assignments (
	id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
	revision BIGINT NOT NULL,
	scope_kind TEXT NOT NULL CHECK (scope_kind IN ('organization', 'application', 'environment')),
	scope_key TEXT NOT NULL,
	application_id TEXT REFERENCES applications(id) ON DELETE CASCADE,
	environment_id TEXT REFERENCES environments(id) ON DELETE CASCADE,
	policy_id TEXT,
	policy_version INTEGER CHECK (policy_version > 0),
	canary_percent INTEGER CHECK (canary_percent BETWEEN 1 AND 100),
	baseline_policy_id TEXT,
	baseline_policy_version INTEGER CHECK (baseline_policy_version > 0),
	restored_from TEXT REFERENCES policy_assignments(id) ON DELETE SET NULL,
	created_by TEXT,
	created_by_email TEXT,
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

-- Each pointer that meets the invariants of an assignment becomes one full
-- assignment: a live scope, a version with rules, a policy that is not
-- archived and that the scope may run. A canary loses its percentage: the new
-- model has no canary without the baseline it started from, which pointers
-- never recorded. The others, a half-set pointer included, are recorded and
-- their scope inherits.
CREATE TEMPORARY TABLE policy_pointers ON COMMIT DROP AS
SELECT q.*,
	q.skipped_because IS NULL AS carried,
	row_number() OVER (PARTITION BY q.organization_id ORDER BY q.rank, q.scope_key) AS position
FROM (
	SELECT p.*, v.status AS version_status, v.canary_percent AS version_canary_percent,
		CASE
			WHEN NOT p.live THEN 'The scope was deleted, so its policy was not carried over.'
			WHEN p.policy_id IS NULL THEN 'The scope named version ' || p.policy_version || ' of no policy, so nothing was carried over.'
			WHEN p.policy_version IS NULL THEN 'The scope named a policy but no version of it, so nothing was carried over.'
			WHEN p.policy_version < 1 THEN 'The scope named version ' || p.policy_version || ', which no version can have, so nothing was carried over.'
			WHEN v.policy_id IS NULL THEN 'The assigned policy version no longer exists, so nothing was carried over.'
			WHEN COALESCE(v.rule_count, 0) = 0 THEN 'The assigned policy version has no rules, so nothing was carried over.'
			WHEN pol.organization_id IS DISTINCT FROM p.organization_id THEN 'The assigned policy belongs to another organization, so nothing was carried over.'
			WHEN pol.archived_at IS NOT NULL THEN 'The assigned policy is archived, so nothing was carried over.'
			WHEN pol.application_id IS NOT NULL AND pol.application_id IS DISTINCT FROM p.application_id
				THEN 'The assigned policy belongs to an application this scope is not part of, so nothing was carried over.'
		END AS skipped_because
	FROM (
		SELECT o.id AS organization_id, 'organization' AS scope_kind, 'organization' AS scope_key,
			NULL::text AS application_id, NULL::text AS environment_id, o.policy_id, o.policy_version, true AS live, 0 AS rank
		FROM organizations o
		WHERE o.policy_id IS NOT NULL OR o.policy_version IS NOT NULL
		UNION ALL
		SELECT a.organization_id, 'application', 'application:' || a.id, a.id, NULL, a.policy_id, a.policy_version, a.deleted_at IS NULL, 1
		FROM applications a
		WHERE a.policy_id IS NOT NULL OR a.policy_version IS NOT NULL
		UNION ALL
		SELECT a.organization_id, 'environment', 'environment:' || e.id, a.id, e.id, e.policy_id, e.policy_version, a.deleted_at IS NULL, 2
		FROM environments e
		JOIN applications a ON a.id = e.application_id
		WHERE e.policy_id IS NOT NULL OR e.policy_version IS NOT NULL
	) p
	LEFT JOIN policy_versions v ON v.policy_id = p.policy_id AND v.version = p.policy_version
	LEFT JOIN policies pol ON pol.id = p.policy_id
) q;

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
	CASE WHEN p.carried THEN 'policy.assignment.migrate' ELSE 'policy.assignment.migration_skipped' END,
	COALESCE(a.id, p.scope_key),
	jsonb_build_object('organization_id', p.organization_id, 'scope', p.scope_key, 'policy_id', p.policy_id, 'version', p.policy_version, 'note',
		COALESCE(p.skipped_because, 'A canary of ' || p.version_canary_percent || '% now covers every agent of the scope.')),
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
