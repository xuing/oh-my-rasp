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

-- A deleted user's email is the last one the log itself shows for the id.
WITH known AS (
	SELECT DISTINCT ON (who) who, email
	FROM (
		SELECT actor_id AS who, details ->> 'email' AS email, created_at
		FROM audit_logs
		WHERE action = 'auth.login' AND actor_id IS NOT NULL
		UNION ALL
		SELECT resource, details ->> 'email', created_at
		FROM audit_logs
		WHERE action IN ('user.create', 'user.update')
	) seen
	WHERE email IS NOT NULL
	ORDER BY who, created_at DESC
)
UPDATE audit_logs a
SET actor_kind = CASE
		WHEN a.actor_id IS NULL OR a.actor_id = 'collector' THEN 'system'
		WHEN EXISTS (SELECT 1 FROM users u WHERE u.id = a.actor_id) THEN 'user'
		WHEN a.actor_id LIKE 'agt\_%' OR a.actor_id = 'agent' THEN 'agent'
		ELSE 'user'
	END,
	actor_id = CASE WHEN a.actor_id = 'collector' THEN NULL ELSE a.actor_id END,
	actor_email = COALESCE((SELECT u.email::text FROM users u WHERE u.id = a.actor_id), (SELECT k.email FROM known k WHERE k.who = a.actor_id)),
	actor_name = (SELECT u.name FROM users u WHERE u.id = a.actor_id)
WHERE a.actor_kind IS NULL;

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
