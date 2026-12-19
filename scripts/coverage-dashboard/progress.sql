-- The current test plan, with one row for every available attempt on this build.
PRAGMA user_version = 18;
PRAGMA foreign_keys = ON;
CREATE TABLE snapshot(
  id INTEGER PRIMARY KEY CHECK(id = 1),
  build TEXT, report TEXT, measured_at TEXT, updated TEXT NOT NULL
);
CREATE TABLE scenarios(
  id TEXT PRIMARY KEY,
  goal TEXT NOT NULL CHECK(goal IN ('vulnerabilities','applications')),
  product TEXT NOT NULL, runtime TEXT NOT NULL, title TEXT NOT NULL,
  boundary INTEGER NOT NULL, running TEXT, status TEXT NOT NULL,
  has_full INTEGER NOT NULL, has_partial INTEGER NOT NULL,
  blocked INTEGER NOT NULL, logged INTEGER NOT NULL,
  tests INTEGER NOT NULL, baseline_failed INTEGER NOT NULL, protected_failed INTEGER NOT NULL,
  note TEXT, next_step TEXT NOT NULL, collection TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE targets(
  scenario TEXT REFERENCES scenarios(id), target TEXT, PRIMARY KEY(scenario,target)
) WITHOUT ROWID;
CREATE TABLE advisory_roots(
  scenario TEXT PRIMARY KEY REFERENCES scenarios(id), title TEXT NOT NULL,
  cause TEXT NOT NULL, fix TEXT NOT NULL, bulletin TEXT
) WITHOUT ROWID;
CREATE TABLE issue_causes(
  scenario TEXT, target TEXT, cause TEXT NOT NULL,
  PRIMARY KEY(scenario,target), FOREIGN KEY(scenario,target) REFERENCES targets(scenario,target)
) WITHOUT ROWID;
CREATE TABLE rule_details(
  rule TEXT PRIMARY KEY, scope TEXT CHECK(scope IN ('general','specific')),
  method TEXT CHECK(method IN ('direct','heuristic')), operation TEXT, signal TEXT, normal TEXT
) WITHOUT ROWID;
CREATE TABLE rule_tests(
  rule TEXT PRIMARY KEY REFERENCES rule_details(rule), ci_run INTEGER NOT NULL CHECK(ci_run>0),
  total INTEGER NOT NULL CHECK(total>0), identical INTEGER NOT NULL CHECK(identical>=0),
  changed INTEGER NOT NULL CHECK(changed>=0), missing INTEGER NOT NULL CHECK(missing>=0),
  policy_only INTEGER NOT NULL CHECK(policy_only>=0), classified INTEGER NOT NULL CHECK(classified>=0),
  CHECK(identical+changed+missing=total AND policy_only+classified<=missing)
) WITHOUT ROWID;
-- A script can test several issues together. Only a result for a single CVE
-- establishes an observation for that identifier. Count a CVE once across scripts.
CREATE VIEW cve_coverage AS
WITH links AS (
  SELECT target, scenario, COUNT(*) OVER(PARTITION BY scenario) AS targets
  FROM targets WHERE target GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'
)
SELECT target AS cve, COUNT(*) AS scenarios,
       SUM(targets=1 AND has_full) AS measured,
       SUM(targets=1 AND status IN ('blocked','detected')) AS detected,
       SUM(targets=1 AND status='blocked') AS blocked,
       SUM(targets=1 AND status='missed') AS missed
FROM links JOIN scenarios s ON s.id=links.scenario
WHERE s.goal='vulnerabilities' GROUP BY target;
CREATE TABLE policy_actions(
  scenario TEXT REFERENCES scenarios(id), rule TEXT, context TEXT CHECK(context IN ('request','background')),
  action TEXT CHECK(action IN ('BLOCK','LOG','MONITOR','SUPPRESS')), comparisons INTEGER CHECK(comparisons>0),
  PRIMARY KEY(scenario,rule,context,action)
) WITHOUT ROWID;
CREATE TABLE stages(
  scenario TEXT REFERENCES scenarios(id), position INTEGER NOT NULL,
  stage TEXT NOT NULL CHECK(stage IN ('examples','recordings','components','full')),
  status TEXT NOT NULL, checks INTEGER NOT NULL, differences INTEGER NOT NULL,
  PRIMARY KEY(scenario,stage)
) WITHOUT ROWID;
CREATE TABLE check_rules(
  scenario TEXT REFERENCES scenarios(id), stage TEXT, rule TEXT, source TEXT,
  occurrences INTEGER NOT NULL, PRIMARY KEY(scenario,stage,rule,source)
) WITHOUT ROWID;
-- Only the rule attached to a particular archived input is counted here.
-- Neither source labels nor a policy lookup establish a detection.
CREATE TABLE input_rule_checks(
  scenario TEXT REFERENCES scenarios(id), rule TEXT, checks INTEGER NOT NULL CHECK(checks>0),
  PRIMARY KEY(scenario,rule)
) WITHOUT ROWID;
CREATE TABLE experiments(
  scenario TEXT REFERENCES scenarios(id), run TEXT, scope TEXT, selected INTEGER, verified INTEGER,
  state TEXT, verdict TEXT, runtime TEXT, started TEXT, test_definition TEXT,
  baseline_tests INTEGER, protected_tests INTEGER, baseline_failed INTEGER, protected_failed INTEGER,
  blocks INTEGER, events INTEGER, starts INTEGER, minimum_passed INTEGER,
  PRIMARY KEY(scenario,run,scope)
) WITHOUT ROWID;
CREATE TABLE command_exits(
  scenario TEXT, run TEXT, scope TEXT, baseline INTEGER NOT NULL, protected INTEGER NOT NULL,
  PRIMARY KEY(scenario,run,scope),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope),
  CHECK(baseline<>0 OR protected<>0)
) WITHOUT ROWID;
CREATE TABLE application_events(
  scenario TEXT, run TEXT, scope TEXT, rule TEXT, action TEXT, occurrences INTEGER NOT NULL CHECK(occurrences>0),
  PRIMARY KEY(scenario,run,scope,rule,action),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
CREATE VIEW rules AS
SELECT scenario,stage,rule,source,occurrences FROM check_rules
UNION ALL
SELECT scenario,scope,rule,action,SUM(occurrences) FROM application_events
GROUP BY scenario,scope,rule,action;
CREATE TABLE phases(
  run TEXT, app TEXT, arm TEXT, duration REAL, tests INTEGER, passed INTEGER, failed INTEGER,
  skipped INTEGER, jvm_starts INTEGER, event_count INTEGER, blocks INTEGER,
  recording_count INTEGER, jvms INTEGER, image TEXT, manifest TEXT,
  PRIMARY KEY(run,app,arm)
) WITHOUT ROWID;
CREATE TABLE alert_timing(
  scenario TEXT, run TEXT, scope TEXT CHECK(scope IN ('full','components')),
  first_worker_ms INTEGER NOT NULL CHECK(first_worker_ms>0),
  before INTEGER NOT NULL CHECK(before>=0), later INTEGER NOT NULL CHECK(later>=0),
  unknown INTEGER NOT NULL CHECK(unknown>=0),
  PRIMARY KEY(scenario,run,scope),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
CREATE TABLE alert_contexts(
  scenario TEXT, run TEXT, scope TEXT, rule TEXT, operation TEXT,
  occurrences INTEGER NOT NULL CHECK(occurrences>0),
  located INTEGER NOT NULL CHECK(located BETWEEN 0 AND occurrences),
  suites INTEGER NOT NULL CHECK(suites>=0), tests INTEGER NOT NULL CHECK(tests>=0 AND suites+tests<=located),
  PRIMARY KEY(scenario,run,scope,rule,operation),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
CREATE INDEX alert_contexts_by_rule ON alert_contexts(rule,operation);
CREATE TABLE alert_bases(
  scenario TEXT, run TEXT, scope TEXT, rule TEXT, operation TEXT, basis TEXT,
  occurrences INTEGER NOT NULL CHECK(occurrences>0),
  PRIMARY KEY(scenario,run,scope,rule,operation,basis),
  FOREIGN KEY(scenario,run,scope,rule,operation) REFERENCES alert_contexts(scenario,run,scope,rule,operation)
) WITHOUT ROWID;
CREATE TABLE alert_source_checks(
  scenario TEXT, run TEXT, scope TEXT, rule TEXT, operation TEXT,
  result TEXT CHECK(result IN ('compiler-expected','compiler-unexpected','test-input')),
  occurrences INTEGER NOT NULL CHECK(occurrences>0),
  PRIMARY KEY(scenario,run,scope,rule,operation,result),
  FOREIGN KEY(scenario,run,scope,rule,operation) REFERENCES alert_contexts(scenario,run,scope,rule,operation)
) WITHOUT ROWID;
-- For tests that failed with protection enabled, store how they did without it.
CREATE TABLE previous_test_outcomes(
  scenario TEXT, run TEXT, scope TEXT, outcome TEXT CHECK(outcome IN ('passed','failed','skipped')),
  occurrences INTEGER NOT NULL CHECK(occurrences>0),
  PRIMARY KEY(scenario,run,scope,outcome),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
CREATE TABLE test_failures(
  scenario TEXT, run TEXT, scope TEXT, arm TEXT CHECK(arm IN ('baseline','block')), category TEXT,
  occurrences INTEGER NOT NULL CHECK(occurrences>0),
  PRIMARY KEY(scenario,run,scope,arm,category),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
CREATE TABLE test_retries(
  scenario TEXT, run TEXT, scope TEXT, methods INTEGER NOT NULL CHECK(methods>0),
  baseline INTEGER NOT NULL CHECK(baseline>=0), protected INTEGER NOT NULL CHECK(protected>=0),
  PRIMARY KEY(scenario,run,scope),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope),
  CHECK(baseline+protected>=methods AND baseline<>protected)
) WITHOUT ROWID;
-- A separate control can help explain an observation. It never contributes
-- to test counts, changes the selected run or decides the application verdict.
CREATE TABLE application_diagnostics(
  scenario TEXT, run TEXT, scope TEXT CHECK(scope IN ('full','components')), kind TEXT,
  metrics TEXT NOT NULL CHECK(json_valid(metrics)), report TEXT NOT NULL, previous_run TEXT,
  PRIMARY KEY(scenario,run,scope,kind),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope),
  FOREIGN KEY(scenario,previous_run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
-- Rechecks of individual cases are a subset of the existing application runs.
-- Never add their counts to the application totals or upgrade the full verdict.
CREATE TABLE application_rechecks(
  scenario TEXT PRIMARY KEY REFERENCES scenarios(id),
  full_passed INTEGER NOT NULL CHECK(full_passed>=0), full_other INTEGER NOT NULL CHECK(full_other>=0),
  partial_passed INTEGER NOT NULL CHECK(partial_passed>=0), partial_changed INTEGER NOT NULL CHECK(partial_changed>=0),
  missing INTEGER NOT NULL CHECK(missing>=0)
) WITHOUT ROWID;
CREATE TABLE test_sources(
  scenario TEXT REFERENCES scenarios(id), stage TEXT, source TEXT, checks INTEGER,
  PRIMARY KEY(scenario,stage,source)
) WITHOUT ROWID;
CREATE TABLE verification_runs(
  id TEXT PRIMARY KEY, checked_utc TEXT NOT NULL, question TEXT NOT NULL, rule TEXT,
  build TEXT NOT NULL, inputs TEXT NOT NULL, reader TEXT NOT NULL, measurements TEXT,
  seconds REAL NOT NULL, current_inputs INTEGER NOT NULL, case_count INTEGER NOT NULL CHECK(case_count>0)
) WITHOUT ROWID;
CREATE TABLE verification_results(
  verification TEXT REFERENCES verification_runs(id), scenario TEXT REFERENCES scenarios(id),
  result TEXT NOT NULL,
  PRIMARY KEY(verification,scenario)
) WITHOUT ROWID;
CREATE TABLE verification_steps(
  verification TEXT, scenario TEXT, position INTEGER NOT NULL, stage TEXT NOT NULL, status TEXT NOT NULL,
  FOREIGN KEY(verification,scenario) REFERENCES verification_results(verification,scenario),
  PRIMARY KEY(verification, scenario, position)
) WITHOUT ROWID;
CREATE TABLE verification_observations(
  verification TEXT, scenario TEXT, observation_sha256 TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('block','log','miss')),
  FOREIGN KEY(verification,scenario) REFERENCES verification_results(verification,scenario),
  PRIMARY KEY(verification,scenario)
) WITHOUT ROWID;
-- Looking up a block should not replace the last policy check or a test of one rule.
CREATE VIEW latest_checks_by_question AS
SELECT * FROM (SELECT v.id AS verification,v.checked_utc,v.question,v.rule,v.seconds,v.case_count,
  r.scenario,s.stage,s.status AS stage_status,r.result,
  ROW_NUMBER() OVER(PARTITION BY r.scenario ORDER BY v.checked_utc DESC,v.id DESC,s.position DESC) AS seq,
  ROW_NUMBER() OVER(PARTITION BY r.scenario,v.question,v.rule
                    ORDER BY v.checked_utc DESC,v.id DESC,s.position DESC) AS question_seq
  FROM verification_runs v JOIN verification_results r ON v.id=r.verification
  LEFT JOIN verification_steps s ON r.verification=s.verification AND r.scenario=s.scenario
  WHERE v.current_inputs=1) WHERE question_seq=1;
CREATE VIEW latest_checks AS SELECT * FROM latest_checks_by_question WHERE seq=1;
CREATE INDEX rules_by_rule ON check_rules(rule,stage);
CREATE INDEX app_events_by_rule ON application_events(rule,scope);
CREATE INDEX by_goal ON scenarios(goal,status);
CREATE VIEW stage_totals AS
SELECT goal, stage, COUNT(*) AS total, SUM(checks>0) AS checked,
       SUM(t.status IN ('equal','matched','blocked','detected')) AS matched,
       SUM(t.status IN ('changed','blocked_unexpected','missed')) AS changed
FROM stages t JOIN scenarios s ON s.id=t.scenario GROUP BY goal,stage;
CREATE VIEW totals AS
SELECT goal, COUNT(*) AS total, SUM(has_full) AS complete,
       (SELECT matched FROM stage_totals WHERE stage='recordings' AND goal=scenarios.goal) AS replayed,
       SUM(has_partial AND NOT has_full) AS partial,
       SUM(NOT has_full AND NOT has_partial) AS unmeasured,
       SUM(status='blocked') AS prevented,
       SUM(status IN ('blocked','detected')) AS detected,
       SUM(status='missed') AS missed, SUM(status='changed') AS changed,
       SUM(status='matched' AND has_full) AS matched, SUM(collection='collected') AS captured, SUM(status='baseline') AS baseline,
       SUM(status='review') AS review, SUM(status='blocked_unexpected') AS unexpected, SUM(blocked) AS blocks,
       SUM(logged) AS alerts, SUM(logged>0) AS alerted_apps, SUM(tests) AS tests,
       SUM(COALESCE(before,0)) AS before_tests,
       SUM(COALESCE(later,0)) AS after_start,
       SUM(logged-COALESCE(before,0)-COALESCE(later,0)) AS unknown_time,
       SUM(running IS NOT NULL AND running<>'queued') AS active, SUM(running IS 'queued') AS queued
FROM scenarios LEFT JOIN (
  SELECT scenario, SUM(before) AS before, SUM(later) AS later FROM alert_timing GROUP BY scenario
) t ON id=t.scenario GROUP BY goal;
CREATE VIEW work_queue AS
SELECT id,goal,product,title,running,status,next_step,
       CASE WHEN status IN ('changed','missed','blocked_unexpected') THEN 0
            WHEN status IN ('baseline','review','failed') THEN 1
            WHEN logged>0 THEN 2 WHEN running IS NOT NULL THEN 3
            WHEN has_partial THEN 4 ELSE 5 END AS priority
FROM scenarios WHERE next_step <> '' ORDER BY priority,product,id;

-- Stable relationships. Layout, search text, expanded rows and sort order stay in the browser.
CREATE TABLE tag_groups(
  id TEXT PRIMARY KEY, label TEXT NOT NULL, parent TEXT REFERENCES tag_groups(id)
) WITHOUT ROWID;
CREATE TABLE tags(
  id TEXT PRIMARY KEY, group_id TEXT NOT NULL REFERENCES tag_groups(id), label TEXT NOT NULL,
  UNIQUE(group_id,label)
) WITHOUT ROWID;
CREATE TABLE rule_tags(
  rule TEXT REFERENCES rule_details(rule), tag TEXT REFERENCES tags(id), PRIMARY KEY(rule,tag)
) WITHOUT ROWID;
CREATE TABLE scenario_tags(
  scenario TEXT REFERENCES scenarios(id), tag TEXT REFERENCES tags(id), source TEXT NOT NULL,
  PRIMARY KEY(scenario,tag,source)
) WITHOUT ROWID;
CREATE TABLE risk_types(
  tag TEXT PRIMARY KEY REFERENCES tags(id), impact TEXT NOT NULL, proposal TEXT NOT NULL,
  check_text TEXT NOT NULL, normal TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE scenario_steps(
  scenario TEXT REFERENCES scenarios(id), position INTEGER NOT NULL, label TEXT NOT NULL, explanation TEXT NOT NULL,
  PRIMARY KEY(scenario,position)
) WITHOUT ROWID;
CREATE TABLE hook_points(
  hook TEXT PRIMARY KEY, tag TEXT REFERENCES tags(id), timing TEXT NOT NULL, inputs TEXT NOT NULL, limitation TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE rule_hooks(
  rule TEXT PRIMARY KEY REFERENCES rule_details(rule), hook TEXT NOT NULL REFERENCES hook_points(hook)
) WITHOUT ROWID;
CREATE TABLE hook_uses(
  scenario TEXT, run TEXT, scope TEXT, hook TEXT REFERENCES hook_points(hook), operation TEXT,
  origin TEXT CHECK(origin IN ('event','jfr')), observations INTEGER NOT NULL CHECK(observations>0),
  PRIMARY KEY(scenario,run,scope,hook,operation,origin),
  FOREIGN KEY(scenario,run,scope) REFERENCES experiments(scenario,run,scope)
) WITHOUT ROWID;
CREATE TABLE rule_sources(
  rule TEXT REFERENCES rule_details(rule), revision TEXT, path TEXT, line INTEGER, end_line INTEGER,
  content_sha256 TEXT NOT NULL, basis TEXT, PRIMARY KEY(rule,revision,path,line)
) WITHOUT ROWID;
CREATE VIEW scenario_rule_links AS
SELECT scenario, rule, source AS kind, SUM(occurrences) AS observations
  FROM rules GROUP BY scenario,rule,source;
CREATE INDEX uses_by_hook ON hook_uses(hook,scenario);
CREATE INDEX scenarios_by_tag ON scenario_tags(tag,scenario);
CREATE INDEX rules_by_tag ON rule_tags(tag,rule);
