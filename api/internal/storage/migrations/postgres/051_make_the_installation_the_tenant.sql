-- The installation is the tenant. Every row carried an organization id with
-- one possible value: the store only ever wrote 'org_default', and nothing in
-- the API creates, lists or selects an organization. The column, the table it
-- points to and the predicate on it in every statement go.
--
-- A database that somehow holds another organization is refused before
-- anything is written: its rows would silently merge into one tenant.
DO $refuse$
BEGIN
	IF EXISTS (SELECT 1 FROM organizations WHERE id <> 'org_default') THEN
		RAISE EXCEPTION 'this database holds an organization other than org_default; an installation is one tenant, so its data cannot be merged automatically'
			USING HINT = 'Move the other organization''s data to an installation of its own, delete it here, and migrate again.';
	END IF;
END
$refuse$;

-- A replica of the previous version still writes organization ids. With the
-- tables locked its write waits, then fails on the missing column, instead of
-- landing in a table that is losing it.
LOCK TABLE organizations, organization_settings, users, applications, policies, policy_assignments, alert_rules, alert_deliveries
	IN ACCESS EXCLUSIVE MODE;

-- The assignment revision counted changes "in the organization".
ALTER TABLE installation_state ADD COLUMN assignment_revision BIGINT NOT NULL DEFAULT 0;
UPDATE installation_state
SET assignment_revision = COALESCE((SELECT assignment_revision FROM organizations WHERE id = 'org_default'), 0);

-- System settings were one row per organization; they are the installation's.
ALTER TABLE organization_settings RENAME TO installation_settings;
ALTER TABLE installation_settings DROP COLUMN organization_id;
ALTER TABLE installation_settings ADD COLUMN id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id);

-- The widest assignment scope is the installation.
ALTER TABLE policy_assignments DROP CONSTRAINT policy_assignments_scope_check;
ALTER TABLE policy_assignments DROP CONSTRAINT policy_assignments_scope_kind_check;
UPDATE policy_assignments SET scope_kind = 'installation', scope_key = 'installation' WHERE scope_kind = 'organization';
ALTER TABLE policy_assignments ADD CONSTRAINT policy_assignments_scope_check CHECK (
	(scope_kind = 'installation' AND application_id IS NULL AND environment_id IS NULL AND scope_key = 'installation')
	OR (scope_kind = 'application' AND application_id IS NOT NULL AND environment_id IS NULL AND scope_key = 'application:' || application_id)
	OR (scope_kind = 'environment' AND application_id IS NOT NULL AND environment_id IS NOT NULL AND scope_key = 'environment:' || environment_id));

-- Dropping the column drops every index and constraint that names it; the
-- ones that still mean something are created again without it.
ALTER TABLE users DROP COLUMN organization_id;
ALTER TABLE applications DROP COLUMN organization_id;
ALTER TABLE policies DROP COLUMN organization_id;
ALTER TABLE policy_assignments DROP COLUMN organization_id;
ALTER TABLE alert_rules DROP COLUMN organization_id;
ALTER TABLE alert_deliveries DROP COLUMN organization_id;
DROP TABLE organizations;

CREATE INDEX idx_users_disabled ON users (disabled_at);
CREATE INDEX idx_users_with_scope ON users (id) WHERE scope_restricted;
CREATE UNIQUE INDEX idx_applications_name_active ON applications (name) WHERE deleted_at IS NULL;
ALTER TABLE policies ADD CONSTRAINT policies_name_key UNIQUE (name);
ALTER TABLE policy_assignments ADD CONSTRAINT policy_assignments_revision_key UNIQUE (revision);
CREATE UNIQUE INDEX idx_policy_assignments_current ON policy_assignments (scope_key) WHERE superseded_at IS NULL;
CREATE INDEX idx_policy_assignments_history ON policy_assignments (scope_key, revision DESC);
CREATE INDEX idx_alert_deliveries_claimable ON alert_deliveries (created_at) WHERE status = 'queued';
CREATE INDEX idx_alert_deliveries_lease_retry ON alert_deliveries (next_attempt_at, lease_until) WHERE status = 'queued';
CREATE INDEX idx_alert_deliveries_created_id ON alert_deliveries (created_at DESC, id DESC);
ALTER TABLE installation_settings RENAME CONSTRAINT organization_settings_public_url_check TO installation_settings_public_url_check;
ALTER TABLE installation_settings RENAME CONSTRAINT organization_settings_agent_minimum_version_check TO installation_settings_agent_minimum_version_check;
