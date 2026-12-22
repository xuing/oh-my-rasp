-- The organization-wide settings were free-form key/value rows nothing
-- validated: the console's two settings beside retention, canary and
-- enforcement keys that nothing ever read. They become typed columns of the
-- installation's one row, and the key/value table is retired. Locking it first
-- makes an old replica's write fail loudly instead of landing in a table
-- nobody reads.
LOCK TABLE system_settings IN ACCESS EXCLUSIVE MODE;

-- A value is the column's, or NULL while it is not set. The checks are the
-- API's grammars for the two settings, written out for Postgres: what the API
-- accepts the column holds, and what it refuses the column refuses, which is
-- also how the copy below decides what an old value is worth keeping.
--
-- The row exists from the start, at revision 1, like every resource the console
-- edits: the first edit is prepared against revision 1 as every later one is
-- against the revision it read. A row nobody has edited holds no values and no
-- editor, which reads as never edited.
CREATE TABLE installation_settings (
	id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
	revision BIGINT NOT NULL DEFAULT 1,
	public_url TEXT CHECK (public_url ~ '^[Hh][Tt][Tt][Pp][Ss]?://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~-]+)(:0*([1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(/([A-Za-z0-9._~!$&''()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?$' AND length(public_url) <= 2048),
	agent_minimum_version TEXT CHECK (agent_minimum_version ~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$' AND length(agent_minimum_version) <= 40),
	-- Who last changed any member, and when, as recorded then; no link to users.
	-- All three are NULL until someone changes a member through the API.
	updated_by TEXT,
	updated_by_email TEXT,
	updated_by_name TEXT,
	updated_at TIMESTAMPTZ
);
INSERT INTO installation_settings DEFAULT VALUES;

-- What an operator chose and the typed row cannot hold stays readable here:
--   SELECT key, value, reason, updated_by, updated_at FROM unmigrated_system_settings;
-- reason is not_valid for a value the new grammar refuses (re-enter it through
-- the API once corrected) and retired for a setting nothing reads any more.
CREATE TABLE unmigrated_system_settings (
	key TEXT PRIMARY KEY,
	value JSONB NOT NULL,
	updated_by TEXT,
	updated_at TIMESTAMPTZ NOT NULL,
	reason TEXT NOT NULL CHECK (reason IN ('not_valid', 'retired'))
);

-- Every installation was seeded with a default for each key: an empty URL and
-- the minimum version 1.0.0 (older installations credited the bootstrap
-- administrator as the editor of those rows, newer ones nobody). The API wrote
-- every change as a system_settings.upsert audit entry, in the same
-- transaction as the row. So a row that holds the seeded value and has no such
-- entry is the seed, whoever its editor column names, and nothing is lost by
-- not copying it, while one that has an entry is an operator's choice even if
-- its editor has since been deleted (the column is then NULL). A row with no
-- entry and another value than the seed is kept: someone changed it.
DO $migrate$
DECLARE
	legacy RECORD;
	candidate TEXT;
	migrated_key TEXT;
	migrated_at TIMESTAMPTZ;
	editor RECORD;
BEGIN
	FOR legacy IN
		SELECT s.key, s.value, s.updated_by, s.updated_at FROM system_settings s
		WHERE EXISTS (SELECT 1 FROM audit_logs a WHERE a.action = 'system_settings.upsert' AND a.resource = s.key)
			OR NOT (s.key NOT IN ('server.public_url', 'agent.minimum_version')
				OR (s.key = 'server.public_url' AND COALESCE(s.value ->> 'url', '') = '')
				OR (s.key = 'agent.minimum_version' AND s.value ->> 'version' = '1.0.0'))
		ORDER BY s.updated_at, s.key
	LOOP
		IF legacy.key NOT IN ('server.public_url', 'agent.minimum_version') THEN
			INSERT INTO unmigrated_system_settings VALUES (legacy.key, legacy.value, legacy.updated_by, legacy.updated_at, 'retired');
			CONTINUE;
		END IF;
		IF jsonb_typeof(legacy.value) <> 'object' THEN
			INSERT INTO unmigrated_system_settings VALUES (legacy.key, legacy.value, legacy.updated_by, legacy.updated_at, 'not_valid');
			CONTINUE;
		END IF;
		-- The first release of the contract allowed a v before the version.
		candidate := CASE legacy.key
			WHEN 'server.public_url' THEN legacy.value ->> 'url'
			ELSE regexp_replace(legacy.value ->> 'version', '^v', '')
		END;
		IF candidate IS NULL OR candidate = '' THEN
			CONTINUE; -- chosen to be unset
		END IF;
		BEGIN
			IF legacy.key = 'server.public_url' THEN
				UPDATE installation_settings SET public_url = candidate;
			ELSE
				UPDATE installation_settings SET agent_minimum_version = candidate;
			END IF;
			migrated_key := legacy.key;
			migrated_at := legacy.updated_at;
		EXCEPTION WHEN check_violation THEN
			INSERT INTO unmigrated_system_settings VALUES (legacy.key, legacy.value, legacy.updated_by, legacy.updated_at, 'not_valid');
		END;
	END LOOP;

	-- The row says who made the last change that is in it, from the audit entry
	-- that change wrote, which names the account as it was then. A value no
	-- entry vouches for says nobody.
	IF migrated_key IS NOT NULL THEN
		SELECT a.actor_id, a.actor_email, a.actor_name INTO editor FROM audit_logs a
		WHERE a.action = 'system_settings.upsert' AND a.resource = migrated_key
		ORDER BY a.created_at DESC, a.id DESC LIMIT 1;
		IF FOUND THEN
			UPDATE installation_settings
			SET updated_by = editor.actor_id, updated_by_email = editor.actor_email, updated_by_name = editor.actor_name, updated_at = migrated_at;
		END IF;
	END IF;
END
$migrate$;

DROP TABLE system_settings;
