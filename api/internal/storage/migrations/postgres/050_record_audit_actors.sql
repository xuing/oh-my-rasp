-- An audit entry names who acted as they were when they acted: the kind of
-- party, the id, and the email and name the account had then. Nothing links
-- to users, so renaming or deleting an account never changes an entry.
ALTER TABLE audit_logs
	ADD COLUMN IF NOT EXISTS actor_kind TEXT,
	ADD COLUMN IF NOT EXISTS actor_email TEXT,
	ADD COLUMN IF NOT EXISTS actor_name TEXT;

-- Entries written before this column existed. The old writers recorded users
-- by id, the agent that registered as the word "agent", ingesting agents by
-- their id or the word "collector", and an unknown actor as NULL.
-- A registration is the new agent acting, and that agent's id is the entry's
-- resource.
UPDATE audit_logs
SET actor_id = resource
WHERE action = 'agent.register' AND actor_id = 'agent';

-- Entries with no actor, or the collector's, were made by the system.
UPDATE audit_logs
SET actor_kind = 'system', actor_id = NULL
WHERE actor_kind IS NULL AND (actor_id IS NULL OR actor_id = 'collector');

-- Every other entry is a user's or an agent's, and which one follows from the
-- id alone: agents are named by their id or by the word "agent". Each distinct
-- id is resolved once here, and the entries take their identity by joining it,
-- so the cost grows with the log and not with the log times the ids. An
-- agent's entries never look a user up. A user's email is the account's, or
-- for a deleted account the last one the log itself shows for the id.
WITH ids AS (
	SELECT DISTINCT actor_id AS id, (actor_id LIKE 'agt\_%' OR actor_id = 'agent') AS is_agent
	FROM audit_logs
	WHERE actor_kind IS NULL
), seen AS (
	SELECT DISTINCT ON (who) who, email
	FROM (
		SELECT a.actor_id AS who, a.details ->> 'email' AS email, a.created_at
		FROM audit_logs a JOIN ids ON ids.id = a.actor_id AND NOT ids.is_agent
		WHERE a.action = 'auth.login'
		UNION ALL
		SELECT a.resource, a.details ->> 'email', a.created_at
		FROM audit_logs a JOIN ids ON ids.id = a.resource AND NOT ids.is_agent
		WHERE a.action IN ('user.create', 'user.update')
	) found
	WHERE email IS NOT NULL
	ORDER BY who, created_at DESC
), identities AS MATERIALIZED (
	SELECT ids.id,
		CASE WHEN ids.is_agent THEN 'agent' ELSE 'user' END AS kind,
		COALESCE(u.email::text, seen.email) AS email,
		u.name AS name
	FROM ids
	LEFT JOIN users u ON NOT ids.is_agent AND u.id = ids.id
	LEFT JOIN seen ON NOT ids.is_agent AND seen.who = ids.id
)
UPDATE audit_logs a
SET actor_kind = i.kind, actor_email = i.email, actor_name = i.name
FROM identities i
WHERE a.actor_kind IS NULL AND a.actor_id = i.id;

-- Agents' own traffic is not audited any more, so no new row is an agent's,
-- but the rows already there keep their kind.
ALTER TABLE audit_logs
	ALTER COLUMN actor_kind SET NOT NULL,
	ADD CONSTRAINT audit_logs_actor_kind_check CHECK (actor_kind IN ('user', 'agent', 'system')),
	ADD CONSTRAINT audit_logs_actor_id_check CHECK ((actor_kind = 'system') = (actor_id IS NULL));

-- Lists page by (created_at, id) under the C collation, newest first, so one
-- index serves every page; the actor and action filters have their own.
-- The old created_at index is a prefix of the first and no longer used.
CREATE INDEX IF NOT EXISTS idx_audit_logs_newest ON audit_logs (created_at DESC, id COLLATE "C" DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs (actor_id, created_at DESC, id COLLATE "C" DESC) WHERE actor_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs (action, created_at DESC, id COLLATE "C" DESC);
DROP INDEX IF EXISTS idx_audit_logs_created_at;
