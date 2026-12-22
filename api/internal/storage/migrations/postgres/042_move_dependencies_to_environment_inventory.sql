-- Dependencies move to one row per application, environment, package version
-- and ecosystem. Rows recorded before environments were tracked cannot be
-- split, so they keep no environment until an agent reports the package again.
-- The risk columns are computed when a report is stored (control.Dependency
-- Assess) and let the list sort and filter in SQL: severity_rank is 0 for no
-- vulnerability, 1 unknown, 2 low, 3 medium, 4 high, 5 critical.

CREATE TABLE application_dependencies (
	id TEXT PRIMARY KEY,
	application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
	environment_id TEXT REFERENCES environments(id) ON DELETE CASCADE,
	agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
	name TEXT NOT NULL,
	version TEXT NOT NULL,
	ecosystem TEXT NOT NULL,
	package_path TEXT NOT NULL DEFAULT '',
	licenses JSONB NOT NULL DEFAULT '[]'::jsonb,
	vulnerabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
	severity_rank SMALLINT NOT NULL DEFAULT 0,
	max_cvss DOUBLE PRECISION NOT NULL DEFAULT 0,
	known_exploited BOOLEAN NOT NULL DEFAULT FALSE,
	first_observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	last_observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_application_dependencies_grain
	ON application_dependencies (application_id, COALESCE(environment_id, ''), name, version, ecosystem);

CREATE INDEX idx_application_dependencies_risk
	ON application_dependencies (application_id, severity_rank DESC, max_cvss DESC, name);

CREATE INDEX idx_application_dependencies_environment
	ON application_dependencies (environment_id) WHERE environment_id IS NOT NULL;

CREATE INDEX idx_application_dependencies_agent
	ON application_dependencies (agent_id) WHERE agent_id IS NOT NULL;

CREATE INDEX idx_application_dependencies_last_observed
	ON application_dependencies (last_observed_at);

-- Old API replicas may still be writing. The lock waits for the writers in
-- flight, so their committed reports are in the copy, and holds off new ones
-- until the old table is gone, which makes them fail instead of committing
-- into a table that was already copied away. It is taken only now: creating
-- the new table's foreign keys above needs locks on agents, applications and
-- environments, and an old replica deleting one of them holds that lock while
-- waiting for this table. Holding this table first would make the two wait for
-- each other.
LOCK TABLE dependency_inventory IN ACCESS EXCLUSIVE MODE;

INSERT INTO application_dependencies (
	id, application_id, environment_id, agent_id, name, version, ecosystem, package_path,
	licenses, vulnerabilities, severity_rank, max_cvss, known_exploited, first_observed_at, last_observed_at
)
SELECT d.id, d.application_id, NULL, d.agent_id, d.name, d.version, d.ecosystem, d.package_path,
	d.licenses, d.vulnerabilities, risk.severity_rank, risk.max_cvss, risk.known_exploited,
	d.first_observed_at, d.last_observed_at
FROM dependency_inventory d
CROSS JOIN LATERAL (
	SELECT
		COALESCE(MAX(CASE lower(btrim(COALESCE(v->>'severity', '')))
			WHEN 'critical' THEN 5
			WHEN 'high' THEN 4
			WHEN 'medium' THEN 3
			WHEN 'low' THEN 2
			ELSE 1
		END), 0)::smallint AS severity_rank,
		COALESCE(MAX(CASE WHEN COALESCE((v->>'cvss')::double precision, 0) BETWEEN 0 AND 10
			THEN COALESCE((v->>'cvss')::double precision, 0) ELSE 0 END), 0)::double precision AS max_cvss,
		COALESCE(BOOL_OR(COALESCE((v->>'known_exploited')::boolean, FALSE)), FALSE) AS known_exploited
	FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d.vulnerabilities) = 'array' THEN d.vulnerabilities ELSE '[]'::jsonb END) AS v
) risk;

DROP TABLE dependency_inventory;
