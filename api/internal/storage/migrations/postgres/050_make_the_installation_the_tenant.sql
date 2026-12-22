-- The installation is the tenant. Every row carried an organization id with
-- one possible value: the store only ever wrote 'org_default', and nothing in
-- the API creates, lists or selects an organization. The column, the table it
-- points to and the predicate on it in every statement go.
--
-- A database that somehow holds another organization is refused before
-- anything is written, by this migration's check (oneTenant): its rows would
-- silently merge into one tenant.

-- A replica of the previous version still writes organization ids. With the
-- tables locked its write waits, then fails on the missing column, instead of
-- landing in a table that is losing it.
LOCK TABLE organizations, users, applications, policies, alert_rules, alert_deliveries IN ACCESS EXCLUSIVE MODE;

-- Dropping the column drops every index and constraint that names it; the
-- ones that still mean something are created again without it. Names were
-- unique in an organization; the next migration makes them unique in the
-- installation.
ALTER TABLE users DROP COLUMN organization_id;
ALTER TABLE applications DROP COLUMN organization_id;
ALTER TABLE policies DROP COLUMN organization_id;
ALTER TABLE alert_rules DROP COLUMN organization_id;
ALTER TABLE alert_deliveries DROP COLUMN organization_id;
DROP TABLE organizations;

CREATE INDEX idx_users_disabled ON users (disabled_at);
CREATE INDEX idx_users_with_scope ON users (id) WHERE scope_restricted;
CREATE INDEX idx_alert_deliveries_claimable ON alert_deliveries (created_at) WHERE status = 'queued';
CREATE INDEX idx_alert_deliveries_lease_retry ON alert_deliveries (next_attempt_at, lease_until) WHERE status = 'queued';
