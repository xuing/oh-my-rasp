-- Protection settings move from one JSON row per scope and key
-- (application_settings) to one typed row per scope, where a NULL field is not
-- set at that scope. This file creates the new table and holds the legacy one
-- still; the conversion is Go (package legacysettings, registered for this
-- migration) and runs next in the same transaction: it copies every legacy row
-- a release could have written so that agents read what they read before,
-- refuses any other row agents read, which undoes this migration, audits the
-- rows no agent read as settings.migration_skipped, removes the credentials
-- older builds kept, and makes application_settings refuse writes. The table itself
-- is dropped by a later migration.

-- updated_by is the id of the user who wrote the row, and updated_by_email and
-- updated_by_name the email and name they had then (a converted row has no
-- name). None is a foreign key: deleting or renaming a user must not rewrite
-- who changed what, and a foreign key would make a settings write wait for a
-- concurrent update of that user's row.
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
	updated_by_name TEXT,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_protection_settings_application
	ON protection_settings (application_id)
	WHERE environment_id IS NULL;

CREATE UNIQUE INDEX idx_protection_settings_environment
	ON protection_settings (environment_id)
	WHERE environment_id IS NOT NULL;

-- Old API replicas may still be writing. EXCLUSIVE waits for the writers in
-- flight, so their committed rows are in the copy, and holds off new ones
-- until the conversion has made the table refuse them, while replicas still
-- serving agents go on reading it. It is taken only now: creating the new
-- table's foreign keys above needs locks on applications and environments,
-- and an old replica creating an application holds the former while it goes
-- on to seed this table. Holding this table first would make the two wait for
-- each other.
LOCK TABLE application_settings IN EXCLUSIVE MODE;
