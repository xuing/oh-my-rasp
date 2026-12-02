ALTER TABLE users ADD COLUMN IF NOT EXISTS scope_restricted BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS user_application_scopes (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, application_id)
);
ALTER TABLE policies ADD COLUMN IF NOT EXISTS application_id TEXT REFERENCES applications(id) ON DELETE RESTRICT;
