-- The organization-wide settings were free-form key/value rows nothing
-- validated: the console's two settings beside retention, canary and
-- enforcement keys that nothing ever read. They become typed columns of one
-- row per organization, and the key/value table is retired. Locking it first
-- makes an old replica's write fail loudly instead of landing in a table
-- nobody reads.
LOCK TABLE system_settings IN ACCESS EXCLUSIVE MODE;

-- A value is the column's, or NULL while it is not set. The checks are the
-- database's guard on the shape of each value, looser than the API's own
-- validation; what the old rows held is kept when it passes them.
CREATE TABLE organization_settings (
	organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
	public_url TEXT CHECK (public_url ~* '^https?://[^/?#@[:space:]]+(/[^?#[:space:]]*)?$' AND length(public_url) <= 2048),
	agent_minimum_version TEXT CHECK (
		agent_minimum_version ~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
		AND length(agent_minimum_version) <= 40),
	-- Who last changed any member, and when, as recorded then; no link to users.
	-- All three are NULL until someone changes a member through the API.
	updated_by TEXT,
	updated_by_email TEXT,
	updated_by_name TEXT,
	updated_at TIMESTAMPTZ
);

-- The seeded version 1.0.0 is a default nobody chose and, with agents still
-- before 1.0.0, would flag them all outdated now that something reads it.
INSERT INTO organization_settings (organization_id, public_url, agent_minimum_version, updated_by, updated_by_email, updated_by_name, updated_at)
SELECT o.id, v.public_url, v.minimum_version, w.updated_by, u.email::text, u.name, w.updated_at
FROM organizations o
CROSS JOIN LATERAL (
	SELECT
		(SELECT NULLIF(value ->> 'url', '') FROM system_settings WHERE key = 'server.public_url'
			AND value ->> 'url' ~* '^https?://[^/?#@[:space:]]+(/[^?#[:space:]]*)?$' AND length(value ->> 'url') <= 2048) AS public_url,
		(SELECT value ->> 'version' FROM system_settings WHERE key = 'agent.minimum_version'
			AND value ->> 'version' ~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'
			AND length(value ->> 'version') <= 40
			AND NOT (value ->> 'version' = '1.0.0' AND updated_by IS NULL)) AS minimum_version
) v
LEFT JOIN LATERAL (
	SELECT updated_by, updated_at FROM system_settings
	WHERE key IN ('server.public_url', 'agent.minimum_version') AND updated_by IS NOT NULL
	ORDER BY updated_at DESC LIMIT 1
) w ON TRUE
LEFT JOIN users u ON u.id = w.updated_by
WHERE v.public_url IS NOT NULL OR v.minimum_version IS NOT NULL;

DROP TABLE system_settings;
