-- Protection settings move from one JSON row per scope and key
-- (application_settings) to one typed row per scope, where a NULL field is not
-- set at that scope. Every legacy row becomes the explicit fields that make
-- agents behave exactly as the config they received from it did, read the way
-- the agents read it (AgentPolicy.PolicyConfig in the Java agents, the
-- outside_request parser shared by the agents and the daemon). The legacy
-- table is dropped in the same transaction, after taking it exclusively, so an
-- older API replica still running fails on the missing table instead of
-- writing settings nobody reads.
--
-- An application row replaced the defaults as a whole and was seeded on every
-- new application, so a field equal to its default stays unset (the default).
-- An environment row replaced the application's value as a whole except for a
-- missing outside_request, which it inherited: every other field it decided
-- becomes explicit, including the block flags and mode a partial row left to
-- the agents' fallbacks (false, monitor). alerts.delivery and
-- dependency.vulnerability_policy were never read by an agent and are not kept.

-- updated_by is the id of the user who wrote the row and updated_by_email the
-- email they had then. Neither is a foreign key: deleting or renaming a user
-- must not rewrite who changed what, and a foreign key would make a settings
-- write wait for a concurrent update of that user's row.
CREATE TABLE protection_settings (
	application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
	environment_id TEXT REFERENCES environments(id) ON DELETE CASCADE,
	hardening_mode TEXT CHECK (hardening_mode IN ('monitor', 'enforce')),
	block_reflection_abuse BOOLEAN,
	block_process_execution BOOLEAN,
	outside_request TEXT CHECK (outside_request IN ('block', 'log')),
	allowlist_enabled BOOLEAN,
	allowlist_entries JSONB CHECK (jsonb_typeof(allowlist_entries) = 'array'),
	decision_model JSONB CHECK (jsonb_typeof(decision_model) = 'object'),
	revision BIGINT NOT NULL CHECK (revision > 0),
	updated_by TEXT,
	updated_by_email TEXT,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_protection_settings_application
	ON protection_settings (application_id)
	WHERE environment_id IS NULL;

CREATE UNIQUE INDEX idx_protection_settings_environment
	ON protection_settings (environment_id)
	WHERE environment_id IS NOT NULL;

-- Old API replicas may still be writing. The lock waits for the writers in
-- flight, so their committed rows are in the copy, and holds off new ones
-- until the legacy table is gone, which makes them fail instead of committing
-- into a table that was already copied away. It is taken only now: creating
-- the new table's foreign keys above needs locks on applications and
-- environments, and an old replica creating an application holds the former
-- while it goes on to seed this table. Holding this table first would make the
-- two wait for each other.
LOCK TABLE application_settings IN ACCESS EXCLUSIVE MODE;

-- A word as the agents read it: characters up to U+0020 around it trimmed,
-- letters lowercased; NULL for a value that is not a string.
CREATE FUNCTION pg_temp.agent_word(value jsonb) RETURNS text LANGUAGE sql IMMUTABLE AS $$
	SELECT CASE WHEN jsonb_typeof(value) = 'string'
		THEN lower(regexp_replace(value #>> '{}', '^[\x01-\x20]+|[\x01-\x20]+$', '', 'g')) END
$$;

-- A Java agent flag: JSON true, or a string reading "true"; anything else,
-- missing included, is false.
CREATE FUNCTION pg_temp.agent_flag(value jsonb) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
	SELECT CASE WHEN jsonb_typeof(value) = 'boolean' THEN value::boolean
		ELSE coalesce(pg_temp.agent_word(value) = 'true', false) END
$$;

-- The Java agents enforce hardening only for a string equal to "enforce"
-- ignoring case, untrimmed; anything else, missing included, is monitor.
CREATE FUNCTION pg_temp.agent_mode(value jsonb) RETURNS text LANGUAGE sql IMMUTABLE AS $$
	SELECT CASE WHEN jsonb_typeof(value) = 'string' AND lower(value #>> '{}') = 'enforce'
		THEN 'enforce' ELSE 'monitor' END
$$;

-- Only "log" restricts outside requests; any other value present leaves the
-- host's setting in force, which block means.
CREATE FUNCTION pg_temp.agent_outside_request(value jsonb) RETURNS text LANGUAGE sql IMMUTABLE AS $$
	SELECT CASE WHEN pg_temp.agent_word(value) = 'log' THEN 'log' ELSE 'block' END
$$;

-- Allowlist entries as the Java agents read them: strings as they are, and
-- integers and booleans by their text (String.valueOf of the Long or Boolean
-- they parse to). The agents skip null and blank entries themselves; null,
-- fractional numbers, objects and arrays, which no request matches, are
-- dropped. Anything but an array is no entries.
CREATE FUNCTION pg_temp.agent_entries(value jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
	SELECT coalesce(jsonb_agg(to_jsonb(item #>> '{}') ORDER BY position), '[]'::jsonb)
	FROM jsonb_array_elements(CASE WHEN jsonb_typeof(value) = 'array' THEN value ELSE '[]'::jsonb END)
		WITH ORDINALITY AS elements(item, position)
	WHERE jsonb_typeof(item) IN ('string', 'boolean')
		OR (jsonb_typeof(item) = 'number' AND item #>> '{}' ~ '^-?[0-9]+$')
$$;

WITH scopes AS (
	SELECT
		s.application_id,
		s.environment_id,
		(array_agg(s.value) FILTER (WHERE s.key = 'protection.hardening'))[1] AS hardening,
		(array_agg(s.value) FILTER (WHERE s.key = 'protection.allowlist'))[1] AS allowlist,
		(array_agg(s.value) FILTER (WHERE s.key = 'protection.decision_model' AND jsonb_typeof(s.value) = 'object'))[1] AS decision_model,
		(array_agg(s.updated_by ORDER BY s.updated_at DESC))[1] AS updated_by,
		(array_agg(u.email ORDER BY s.updated_at DESC))[1] AS updated_by_email,
		max(s.updated_at) AS updated_at
	FROM application_settings s
	LEFT JOIN environments e ON e.id = s.environment_id
	LEFT JOIN users u ON u.id = s.updated_by
	WHERE s.key IN ('protection.hardening', 'protection.allowlist', 'protection.decision_model')
		AND (s.environment_id IS NULL OR e.application_id = s.application_id)
	GROUP BY s.application_id, s.environment_id
),
fields AS (
	SELECT
		application_id,
		environment_id,
		CASE WHEN environment_id IS NULL
			THEN nullif(pg_temp.agent_mode(hardening -> 'mode'), 'monitor')
			ELSE pg_temp.agent_mode(hardening -> 'mode') END AS hardening_mode,
		CASE WHEN environment_id IS NULL
			THEN nullif(pg_temp.agent_flag(hardening -> 'block_reflection_abuse'), true)
			ELSE pg_temp.agent_flag(hardening -> 'block_reflection_abuse') END AS block_reflection_abuse,
		CASE WHEN environment_id IS NULL
			THEN nullif(pg_temp.agent_flag(hardening -> 'block_process_execution'), true)
			ELSE pg_temp.agent_flag(hardening -> 'block_process_execution') END AS block_process_execution,
		CASE WHEN NOT coalesce(hardening ? 'outside_request', false) THEN NULL
			WHEN environment_id IS NULL
			THEN nullif(pg_temp.agent_outside_request(hardening -> 'outside_request'), 'block')
			ELSE pg_temp.agent_outside_request(hardening -> 'outside_request') END AS outside_request,
		CASE WHEN environment_id IS NULL
			THEN nullif(pg_temp.agent_flag(allowlist -> 'enabled'), false)
			ELSE pg_temp.agent_flag(allowlist -> 'enabled') END AS allowlist_enabled,
		CASE WHEN environment_id IS NULL
			THEN nullif(pg_temp.agent_entries(allowlist -> 'entries'), '[]'::jsonb)
			ELSE pg_temp.agent_entries(allowlist -> 'entries') END AS allowlist_entries,
		decision_model - 'api_key' - 'clear_api_key' - 'api_key_configured' AS decision_model,
		hardening IS NOT NULL AS has_hardening,
		allowlist IS NOT NULL AS has_allowlist,
		updated_by,
		updated_by_email,
		updated_at
	FROM scopes
)
INSERT INTO protection_settings (application_id, environment_id, hardening_mode, block_reflection_abuse, block_process_execution,
	outside_request, allowlist_enabled, allowlist_entries, decision_model, revision, updated_by, updated_by_email, updated_at)
SELECT
	application_id,
	environment_id,
	CASE WHEN has_hardening THEN hardening_mode END,
	CASE WHEN has_hardening THEN block_reflection_abuse END,
	CASE WHEN has_hardening THEN block_process_execution END,
	outside_request,
	CASE WHEN has_allowlist THEN allowlist_enabled END,
	CASE WHEN has_allowlist THEN allowlist_entries END,
	decision_model,
	1,
	updated_by,
	updated_by_email,
	updated_at
FROM fields
WHERE (has_hardening AND (hardening_mode IS NOT NULL OR block_reflection_abuse IS NOT NULL OR block_process_execution IS NOT NULL
		OR outside_request IS NOT NULL))
	OR (has_allowlist AND (allowlist_enabled IS NOT NULL OR allowlist_entries IS NOT NULL))
	OR decision_model IS NOT NULL;

DROP FUNCTION pg_temp.agent_entries(jsonb);
DROP FUNCTION pg_temp.agent_outside_request(jsonb);
DROP FUNCTION pg_temp.agent_mode(jsonb);
DROP FUNCTION pg_temp.agent_flag(jsonb);
DROP FUNCTION pg_temp.agent_word(jsonb);

DROP TABLE application_settings;
