ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;

-- Accounts that signed in before the column existed get the time of their
-- newest retained successful sign-in; an account with none stays empty, which
-- the API reports as "no recorded sign-in".
UPDATE users
SET last_login_at = signed_in.at
FROM (
	SELECT actor_id, max(created_at) AS at
	FROM audit_logs
	WHERE action = 'auth.login'
	GROUP BY actor_id
) AS signed_in
WHERE users.id = signed_in.actor_id AND users.last_login_at IS NULL;
