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
--
-- A decision model keeps the members it had, no more: the daemon applies it as
-- a patch over its own configuration, so a member that was missing is the
-- daemon's to decide and is not filled in with a default. The endpoint is kept
-- as the old API handed it to agents, without userinfo, query or fragment, and
-- API keys are dropped. A model the daemon refused whatever its configuration
-- (a member of the wrong type or out of range, an unknown provider or hook, an
-- enabled model without an endpoint) never took effect, so it is converted to
-- no model at that scope, and settings.migration_skipped in the audit log says
-- where and why. At an environment that leaves the application's model in
-- force there. A model whose refusal depends on the daemon's own configuration,
-- or on the endpoint's host, is converted as it is and the daemon judges it as
-- before.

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

-- Double.toString of the double a JSON number text parses to, which is how
-- the Java agents see every number they read: SimpleJson parses integer text
-- as a long and the rest as a double, and the agents then hold both as a
-- double (the ternary in readNumber promotes the long). A value from 1e-3 up to
-- 1e7 is written in plain decimal with at least one fractional digit, any
-- other in scientific notation, "1.0E7", "1.0E-4". The digits are the fewest
-- that read back as the same double, and at least two, which for a subnormal
-- double can make a different number than one digit would (4.9E-324 where
-- Postgres writes 5e-324).
-- Postgres writes digits that are sometimes more than the fewest (it leaves
-- out a decimal that lies exactly on the edge of what rounds to the double, as
-- 1e23 does, and in some other cases), so they are shortened here as far as the
-- double still reads back the same.
-- The old API handed numbers to the agents through float64, so a value no
-- double can hold on the small side was 0, and on the large side an error
-- before any agent saw it; the latter has no entry to carry, so it is
-- "Infinity" here, as Java parses it.
CREATE FUNCTION pg_temp.java_double(value numeric) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
	subnormal_unit CONSTANT numeric := 1::numeric / (2::numeric ^ 1074);
	parsed double precision;
	parts text[];
	negative boolean;
	digits text;
	point integer;
	scientific integer;
	shown text;
	shorter text;
	exact numeric;
	around integer;
	two numeric;
BEGIN
	BEGIN
		parsed := value::double precision;
	EXCEPTION WHEN numeric_value_out_of_range THEN
		IF abs(value) >= 1 THEN
			RETURN CASE WHEN value < 0 THEN '-Infinity' ELSE 'Infinity' END;
		END IF;
		RETURN '0.0';
	END;
	IF parsed = 0 THEN
		RETURN '0.0';
	END IF;
	parts := regexp_match(parsed::text, '^(-?)([0-9]*)\.?([0-9]*)(?:e([+-][0-9]+))?$');
	negative := parts[1] = '-';
	digits := parts[2] || parts[3];
	point := length(parts[2]) + coalesce(parts[4]::integer, 0);
	point := point - (length(digits) - length(ltrim(digits, '0')));
	digits := rtrim(ltrim(digits, '0'), '0');

	WHILE length(digits) > 1 LOOP
		-- A decimal with one digit less that reads back as the double is one
		-- of the two neighbours of these digits at that length.
		shorter := NULL;
		FOREACH around IN ARRAY ARRAY[0, 1] LOOP
			shown := (floor(digits::numeric / 10) + around)::text;
			BEGIN
				IF (shown || 'e' || (point - length(digits) + 1))::double precision = abs(parsed) THEN
					shorter := shown;
					EXIT;
				END IF;
			EXCEPTION WHEN numeric_value_out_of_range THEN
				NULL; -- rounded up past the largest double
			END;
		END LOOP;
		EXIT WHEN shorter IS NULL;
		point := length(shorter) + point - length(digits) + 1;
		digits := rtrim(shorter, '0');
	END LOOP;
	scientific := point - 1;

	IF length(digits) = 1 AND abs(parsed) < 2.2250738585072014e-308 THEN
		exact := round(abs(value) / subnormal_unit) * subnormal_unit;
		around := floor(log(exact));
		two := round(exact / (10::numeric ^ (around - 1)));
		IF two = 100 THEN
			digits := '1';
			scientific := around + 1;
		ELSE
			digits := rtrim(two::text, '0');
			scientific := around;
		END IF;
		point := scientific + 1;
	END IF;

	IF scientific >= -3 AND scientific < 7 THEN
		IF point <= 0 THEN
			shown := '0.' || repeat('0', -point) || digits;
		ELSIF length(digits) <= point THEN
			shown := digits || repeat('0', point - length(digits)) || '.0';
		ELSE
			shown := substr(digits, 1, point) || '.' || substr(digits, point + 1);
		END IF;
	ELSE
		shown := substr(digits, 1, 1) || '.' || coalesce(nullif(substr(digits, 2), ''), '0') || 'E' || scientific;
	END IF;
	RETURN CASE WHEN negative THEN '-' || shown ELSE shown END;
END
$$;

-- String.valueOf of an allowlist entry as the Java agents parsed it, which for
-- a list or an object is its toString: "[a, 1.0]", "{k=v}", "null" for a null
-- inside. The agents read an object's members in the order the API sent them,
-- which was by key, byte by byte.
CREATE FUNCTION pg_temp.java_string(value jsonb) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
	RETURN CASE jsonb_typeof(value)
		WHEN 'string' THEN value #>> '{}'
		WHEN 'number' THEN pg_temp.java_double((value #>> '{}')::numeric)
		WHEN 'null' THEN 'null'
		WHEN 'array' THEN '[' || coalesce((
			SELECT string_agg(pg_temp.java_string(item), ', ' ORDER BY position)
			FROM jsonb_array_elements(value) WITH ORDINALITY AS items(item, position)), '') || ']'
		WHEN 'object' THEN '{' || coalesce((
			SELECT string_agg(member || '=' || pg_temp.java_string(item), ', ' ORDER BY member COLLATE "C")
			FROM jsonb_each(value) AS members(member, item)), '') || '}'
		ELSE value #>> '{}' END;
END
$$;

-- Allowlist entries as the Java agents read them: the text of each entry, which
-- java_string works out for every JSON type. The agents skip null and blank
-- entries themselves; null is dropped here. Anything but an array is no entries.
CREATE FUNCTION pg_temp.agent_entries(value jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
	SELECT coalesce(jsonb_agg(to_jsonb(pg_temp.java_string(item)) ORDER BY position), '[]'::jsonb)
	FROM jsonb_array_elements(CASE WHEN jsonb_typeof(value) = 'array' THEN value ELSE '[]'::jsonb END)
		WITH ORDINALITY AS elements(item, position)
	WHERE jsonb_typeof(item) <> 'null'
$$;

-- A legacy decision model's endpoint as the API handed it to agents: only an
-- https URL with a host survives, without userinfo, query or fragment, and
-- anything else (a number, an http URL, text that is no URL) read as "". The
-- path keeps the spelling it was stored in.
CREATE FUNCTION pg_temp.legacy_endpoint(value jsonb) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
	parts text[];
	host text;
BEGIN
	IF jsonb_typeof(value) <> 'string' THEN
		RETURN '';
	END IF;
	parts := regexp_match(regexp_replace(value #>> '{}', '^\s+|\s+$', '', 'g'), '^[Hh][Tt][Tt][Pp][Ss]://([^/?#]*)([^?#]*)');
	IF parts IS NULL THEN
		RETURN '';
	END IF;
	host := regexp_replace(parts[1], '^.*@', '');
	IF host !~ '^(\[[^\]]+\]|[^:\[\]]+)(:[0-9]*)?$' THEN
		RETURN '';
	END IF;
	RETURN 'https://' || host || parts[2];
END
$$;

-- Why the daemon refuses a legacy decision model whatever its host's own
-- configuration is, or NULL. The daemon applies the model as a patch over that
-- configuration, so what depends on the host (a model that enables without an
-- endpoint, a log threshold above the host's block threshold) is not judged
-- here: it is kept as stored and the daemon judges it as before. What is judged
-- is each member by itself, as the daemon's patch decodes it and its
-- validation checks it (daemon/src/decision/config.rs). Numbers are read the
-- way the API sent them, as float64.
CREATE FUNCTION pg_temp.decision_model_refusal(model jsonb) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
	member text;
	item jsonb;
	word text;
	block double precision;
	log double precision;
	seen text[];
	hook text;
BEGIN
	FOREACH member IN ARRAY ARRAY['enabled', 'require_suspicious'] LOOP
		IF jsonb_typeof(model -> member) NOT IN ('boolean', 'null') THEN
			RETURN member || ' is not true or false';
		END IF;
	END LOOP;
	FOREACH member IN ARRAY ARRAY['provider', 'model', 'fail_mode', 'trigger_mode'] LOOP
		IF jsonb_typeof(model -> member) NOT IN ('string', 'null') THEN
			RETURN member || ' is not text';
		END IF;
	END LOOP;
	FOREACH member IN ARRAY ARRAY['block_threshold', 'log_threshold'] LOOP
		IF jsonb_typeof(model -> member) NOT IN ('number', 'null') THEN
			RETURN member || ' is not a number';
		END IF;
	END LOOP;
	FOREACH member IN ARRAY ARRAY['timeout_ms', 'cache_ttl_secs', 'cache_max_entries'] LOOP
		IF jsonb_typeof(model -> member) NOT IN ('number', 'null') THEN
			RETURN member || ' is not a whole number';
		ELSIF jsonb_typeof(model -> member) = 'number'
			AND NOT ((model ->> member)::double precision >= 0 AND (model ->> member)::double precision < 18446744073709551616::double precision
				AND (model ->> member)::double precision = trunc((model ->> member)::double precision)) THEN
			RETURN member || ' is not a whole number';
		END IF;
	END LOOP;
	FOREACH member IN ARRAY ARRAY['enabled_hooks', 'uri_allowlist', 'uri_excludelist'] LOOP
		IF jsonb_typeof(model -> member) NOT IN ('array', 'null') THEN
			RETURN member || ' is not a list of text';
		ELSIF jsonb_typeof(model -> member) = 'array' AND EXISTS (
			SELECT 1 FROM jsonb_array_elements(model -> member) AS entry WHERE jsonb_typeof(entry) <> 'string'
		) THEN
			RETURN member || ' is not a list of text';
		END IF;
	END LOOP;

	word := lower(btrim(model ->> 'provider', E' \t\n\v\f\r'));
	IF word NOT IN ('', 'jev', 'openai_decisions', 'generic_http', 'openai_compatible') THEN
		RETURN 'provider is not one the daemon supports';
	END IF;
	-- An endpoint the old API could not hand on (it sent ""), for a provider
	-- the daemon has no endpoint of its own for.
	IF model -> 'enabled' = 'true'::jsonb AND model ? 'endpoint' AND pg_temp.legacy_endpoint(model -> 'endpoint') = ''
		AND word IN ('generic_http', 'openai_compatible') THEN
		RETURN 'enabled without an endpoint the daemon can use';
	END IF;
	IF jsonb_typeof(model -> 'timeout_ms') = 'number'
		AND ((model ->> 'timeout_ms')::double precision < 100 OR (model ->> 'timeout_ms')::double precision > 15000) THEN
		RETURN 'timeout_ms is not between 100 and 15000';
	END IF;
	block := (model ->> 'block_threshold')::double precision;
	log := (model ->> 'log_threshold')::double precision;
	IF block IS NOT NULL AND NOT (block > 0 AND block <= 1) THEN
		RETURN 'block_threshold is not above 0 and at most 1';
	END IF;
	IF log IS NOT NULL AND NOT (log >= 0 AND log <= 1) THEN
		RETURN 'log_threshold is not between 0 and 1';
	END IF;
	IF block IS NOT NULL AND log IS NOT NULL AND log > block THEN
		RETURN 'log_threshold is above block_threshold';
	END IF;
	IF model ->> 'fail_mode' IS NOT NULL AND lower(btrim(model ->> 'fail_mode', E' \t\n\v\f\r')) NOT IN ('open', 'closed') THEN
		RETURN 'fail_mode is not open or closed';
	END IF;
	IF model ->> 'trigger_mode' IS NOT NULL
		AND lower(btrim(model ->> 'trigger_mode', E' \t\n\v\f\r')) NOT IN ('suspicious_miss', 'adjudicate_findings', 'both') THEN
		RETURN 'trigger_mode is not one the daemon supports';
	END IF;

	-- Hooks are checked in order up to a "*", which stands for all of them.
	FOR hook IN
		SELECT lower(btrim(entry #>> '{}', E' \t\n\v\f\r'))
		FROM jsonb_array_elements(CASE WHEN jsonb_typeof(model -> 'enabled_hooks') = 'array' THEN model -> 'enabled_hooks' ELSE '[]'::jsonb END)
			WITH ORDINALITY AS entries(entry, position)
		ORDER BY position
	LOOP
		EXIT WHEN hook = '*';
		IF hook <> '' AND hook NOT IN ('command', 'deserialization', 'expression', 'fileupload', 'jndi', 'readfile', 'request', 'sql', 'ssrf', 'writefile', 'xxe') THEN
			RETURN 'enabled_hooks names a hook the daemon does not have';
		END IF;
	END LOOP;

	FOREACH member IN ARRAY ARRAY['uri_allowlist', 'uri_excludelist'] LOOP
		IF EXISTS (
			SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(model -> member) = 'array' THEN model -> member ELSE '[]'::jsonb END) AS pattern
			WHERE octet_length(btrim(pattern, E' \t\n\v\f\r')) > 256 OR btrim(pattern, E' \t\n\v\f\r') ~ '[\x01-\x1f\x7f]'
		) THEN
			RETURN member || ' has an entry the daemon refuses';
		END IF;
		IF (
			SELECT count(DISTINCT btrim(pattern, E' \t\n\v\f\r')) FILTER (WHERE btrim(pattern, E' \t\n\v\f\r') <> '')
			FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(model -> member) = 'array' THEN model -> member ELSE '[]'::jsonb END) AS pattern
		) > 128 THEN
			RETURN member || ' has more than 128 entries';
		END IF;
	END LOOP;
	RETURN NULL;
EXCEPTION WHEN numeric_value_out_of_range THEN
	RETURN 'a number is out of range';
END
$$;

-- The members the daemon takes from a legacy decision model, as the API sent
-- them: the thirteen it keeps, those that were null left out (the daemon reads
-- null as not set), the endpoint as legacy_endpoint reads it, the others
-- (API keys, cache sizes the daemon never takes from a cloud policy) dropped.
CREATE FUNCTION pg_temp.decision_model_overlay(model jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
	SELECT coalesce(jsonb_object_agg(member, CASE member
			WHEN 'endpoint' THEN to_jsonb(pg_temp.legacy_endpoint(value))
			WHEN 'timeout_ms' THEN to_jsonb((value #>> '{}')::double precision::bigint)
			WHEN 'block_threshold' THEN to_jsonb((value #>> '{}')::double precision)
			WHEN 'log_threshold' THEN to_jsonb((value #>> '{}')::double precision)
			ELSE value END), '{}'::jsonb)
	FROM jsonb_each(model) AS members(member, value)
	WHERE member IN ('enabled', 'provider', 'endpoint', 'model', 'block_threshold', 'log_threshold', 'timeout_ms', 'fail_mode',
			'trigger_mode', 'require_suspicious', 'enabled_hooks', 'uri_allowlist', 'uri_excludelist')
		AND (jsonb_typeof(value) <> 'null' OR member = 'endpoint')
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
		CASE WHEN decision_model IS NOT NULL AND pg_temp.decision_model_refusal(decision_model) IS NULL
			THEN pg_temp.decision_model_overlay(decision_model) END AS decision_model,
		pg_temp.decision_model_refusal(decision_model) AS decision_model_refusal,
		hardening IS NOT NULL AS has_hardening,
		allowlist IS NOT NULL AS has_allowlist,
		updated_by,
		updated_by_email,
		updated_at
	FROM scopes
),
skipped AS (
	INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at)
	SELECT 'aud_' || substr(md5(random()::text || clock_timestamp()::text || application_id || coalesce(environment_id, '')), 1, 16), NULL,
		'settings.migration_skipped', application_id,
		jsonb_build_object('scope', CASE WHEN environment_id IS NULL THEN 'application' ELSE 'environment' END,
			'environment_id', coalesce(environment_id, ''), 'setting', 'decision_model', 'reason', decision_model_refusal),
		now()
	FROM fields
	WHERE decision_model_refusal IS NOT NULL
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

DROP FUNCTION pg_temp.decision_model_overlay(jsonb);
DROP FUNCTION pg_temp.decision_model_refusal(jsonb);
DROP FUNCTION pg_temp.legacy_endpoint(jsonb);
DROP FUNCTION pg_temp.agent_entries(jsonb);
DROP FUNCTION pg_temp.java_string(jsonb);
DROP FUNCTION pg_temp.java_double(numeric);
DROP FUNCTION pg_temp.agent_outside_request(jsonb);
DROP FUNCTION pg_temp.agent_mode(jsonb);
DROP FUNCTION pg_temp.agent_flag(jsonb);
DROP FUNCTION pg_temp.agent_word(jsonb);

DROP TABLE application_settings;
