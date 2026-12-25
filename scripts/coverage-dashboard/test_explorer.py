"""A confirmed alert, a sampled method and a rule association have distinct meanings."""
from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import analysis_catalogue
import alert_context
import coverage_data
import explorer
import progress
import progress_store
import protection_result
import rule_sources
from application_measurements import worker_options
from test_progress_store import ADVISORY, APP, BUILD, RUN, SCENARIO, SID, pair, view

ROOT = Path(__file__).resolve().parents[2]
FIRST = "java_compile_runtime"
SECOND = "command_common"


def demo():
    data = view()
    data["rules"] = {FIRST: dict(hook="java_compile"), SECOND: dict(hook="command")}
    data["checkFacts"] = analysis_catalogue.checks(data["rules"])
    data["groups"] = {SID: dict(rules=[FIRST, SECOND],
                                explanation=dict(title="Review", cause="Cause", fix="Fix", risks=["code"],
                                                 steps=[dict(label="Origin", text="Example")]))}
    data["builds"][BUILD][APP] = [pair(events=2, verdict="recorded-only",
                                     rules=[dict(id=FIRST, action="log", count=2)])]
    data["layerReports"][BUILD]["rows"][SCENARIO]["samplesByRun"] = {
        RUN: {"beforeProcessLaunch": 3, "notARealHook": 45}}
    return data


class NavigationTest(unittest.TestCase):
    def test_two_distinct_subsets_do_not_duplicate_event_counts_or_share_alert_evidence(self):
        data = demo()
        runs = [pair("20261211T1%d0000Z-00000000000%d" % (n, n), recipe=str(n), events=n,
                     verdict="recorded-only", rules=[dict(id=FIRST, action="log", count=n)])
                for n in (1, 2)]
        data["supplemental"] = {BUILD: {APP: runs}}
        with closing(progress_store.build_database(data)) as db:
            observations = dict(db.execute(
                "SELECT run,observations FROM hook_uses WHERE scope='components' AND origin='event'"))
            self.assertEqual({runs[0]["run"]: 1, runs[1]["run"]: 2}, observations)
            self.assertEqual(5, db.execute(
                "SELECT observations FROM scenario_rule_links WHERE scenario=? AND rule=? AND kind='log'",
                (SCENARIO, FIRST)).fetchone()[0])
        runs[0]["junitOutput"] = dict(contexts=[dict(rule=FIRST, operation="compiler", count=2,
                                                    located=0, suites=0, tests=0)])
        with self.assertRaisesRegex(ValueError, "More described"):
            progress_store.build_database(data)

    def test_archived_input_check_does_not_fill_a_gap_in_the_test_suite(self):
        data = demo()
        data["retainedRuleCases"] = {BUILD: dict(hostedRun=123, rules={
            FIRST: dict(total=4, identical=3, missing=1, classified=1)})}
        with closing(progress_store.build_database(data)) as db:
            graph = progress_store.project(db)
            self.assertEqual(dict(total=4, identical=3, missing=1, changed=0, policy_only=0, classified=1, ci_run=123),
                             graph["ruleDetails"][FIRST]["tests"])
            self.assertNotIn("tests", graph["ruleDetails"][SECOND])
            self.assertEqual(0,graph["totals"]["vulnerabilities"]["complete"])
            self.assertEqual(2,graph["totals"]["applications"]["alerts"])
            text = "\n".join(progress.rule_summary(dict(ruleDetails=graph["ruleDetails"], items=[], hookUses=[]), FIRST))
            self.assertIn("缺少 1 项", text)
            self.assertIn("未运行应用", text)
        data["retainedRuleCases"] = {"0"*64: data["retainedRuleCases"][BUILD]}
        with closing(progress_store.build_database(data)) as db:
            self.assertFalse(db.execute("SELECT 1 FROM rule_tests").fetchone())

    def test_bidirectional_lookups_never_promote_a_sample_to_a_hit(self):
        with closing(progress_store.build_database(demo())) as db:
            graph = progress_store.project(db)
            self.assertEqual({(ADVISORY,FIRST,"script",0), (ADVISORY,SECOND,"script",0), (SCENARIO,FIRST,"log",2)},
                             {(r["scenario"],r["rule"],r["kind"],r["count"]) for r in graph["links"]})
            self.assertEqual({("command",3), ("java_compile",2)}, {(u["hook"],u["count"]) for u in graph["hookUses"]})
            self.assertEqual(2,graph["totals"]["applications"]["alerts"])
            self.assertEqual(0,graph["totals"]["vulnerabilities"]["detected"])
            self.assertNotIn("notARealHook",json.dumps(graph))
            self.assertEqual([],db.execute("PRAGMA foreign_key_check").fetchall())
            self.assertEqual("ok",db.execute("PRAGMA integrity_check").fetchone()[0])
            self.assertEqual("Example",graph["scenarios"][ADVISORY]["explanation"]["steps"][0]["text"])
            self.assertTrue(graph["scenarios"][ADVISORY]["explanation"]["ideas"])
            self.assertIn("risk-code",graph["scenarios"][SCENARIO]["tags"])
            self.assertNotIn("risk-command",graph["scenarios"][SCENARIO]["tags"])

    def test_only_verified_selected_runs_are_eligible(self):
        data = demo()
        data["builds"][BUILD][APP].append(pair("20261212T085100Z-000000000002"))
        with closing(progress_store.build_database(data)) as db:
            self.assertEqual([],progress_store.project(db)["hookUses"])
        data["builds"][BUILD][APP] = [pair(raw=False)]
        with closing(progress_store.build_database(data)) as db:
            self.assertEqual([],progress_store.project(db)["hookUses"])

    def test_worker_samples_belong_to_the_protected_jvm(self):
        method = "beforeStreamFileRead"
        identity = "456\t12000\tgradle-test\ttrue\tfalse\ttrue"
        row = identity + "\t" + method + "=2"
        self.assertEqual({method: 2}, worker_options.summarize("block", [row])["hook_samples"])
        self.assertEqual({}, worker_options.summarize("baseline", [row])["hook_samples"])
        self.assertEqual({}, worker_options.summarize("block", [row.replace("true","false")])["hook_samples"])
        with self.assertRaises(ValueError):
            worker_options.summarize("block", [identity+"\tbogus/path=1"])

    def test_multi_rule_events_keep_each_actual_action(self):
        from hashlib import sha256
        script = "sample/example.sh"
        raw = json.dumps(dict(schema=1, run_id="20261212T082300Z", agent_sha256=BUILD, script=script,
                              script_sha256="f"*64, baseline_confirmed=True, protected_step_completed=True,
                              events_complete=True, prevented=True,
                              events=[dict(phase="test",algorithm="a",action="block"),
                                      dict(phase="test",algorithm="b",action="log")])).encode()
        checksum = sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root/"observations").mkdir()
            (root/"observations"/(checksum+".json")).write_bytes(raw)
            proof = protection_result.read(root,checksum,run="20261212T082300Z",build=BUILD,script=script,
                                           source=dict(scriptSha="f"*64,rules=[FIRST,SECOND]),
                                           aliases={"a":FIRST,"b":SECOND})
        data = demo()
        data["cases"][SID]["receipts"][BUILD] = dict(proof, latest="20261212T082300Z",last=["passed"])
        with closing(progress_store.build_database(data)) as db:
            links = progress_store.project(db)["links"]
            self.assertEqual({(FIRST, "block"), (SECOND, "log")},
                             {(l["rule"],l["kind"]) for l in links if l["scenario"]==ADVISORY and l["kind"]!="script"})

    def test_lookup_by_rule_and_tag_preserves_evidence_types(self):
        with tempfile.TemporaryDirectory() as t, closing(progress_store.build_database(demo())) as db:
            p = Path(t)/"progress.sqlite3"
            p.write_bytes(db.serialize())
            data = progress.read(p,rule=SECOND)
            self.assertEqual([ADVISORY], [item["id"] for item in data["items"]])
            self.assertEqual([SCENARIO], [item["scenario"] for item in data["hookUses"]])
            self.assertEqual(2, len(progress.read(p,tag="代码注入")["items"]))
            with self.assertRaises(ValueError):
                progress.read(p,tag="Unknown")

    def test_catalogue_maps_every_rule_and_recognizes_only_real_entry_methods(self):
        rules,_ = coverage_data.registry(ROOT)
        details = analysis_catalogue.checks(rules)
        hooks = json.loads(explorer.HOOKS.read_bytes())
        risks = json.loads(explorer.TYPES.read_bytes())
        self.assertEqual(rules.keys(),details.keys())
        self.assertEqual(set(hooks),{v["hook"] for v in rules.values()})
        for v in details.values():
            self.assertTrue(v["risks"] and set(v["risks"]) <= set(risks))
        methods = [name for hook in hooks.values() for name in hook["methods"]]
        older = [name for hook in hooks.values() for name in hook.get("older_methods", [])]
        self.assertEqual(len(methods+older),len(set(methods+older)))
        code = (ROOT/"java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java").read_text()
        self.assertFalse([method for method in methods if method+"(" not in code])
        self.assertFalse([method for method in older if " "+method+"(" in code])

    def test_public_code_requires_a_production_source_location_and_a_bound_revision(self):
        good = "java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/Example.java"
        source = dict(revision="4"*40,path=good,line=1,end_line=2,content_sha256="c"*64,snippet="DEMO_BODY")
        for bad in (dict(path="/private/other.java"),dict(path=good.replace("main","test")),
                    dict(revision="main"),dict(end_line=1000)):
            with self.assertRaises(ValueError):
                rule_sources.public(source|bad)
        locations = {FIRST:[source]}
        with closing(progress_store.build_database(demo(), locations=locations)) as db:
            self.assertNotIn(b"DEMO_BODY",db.serialize())
            self.assertEqual("DEMO_BODY",progress_store.project(db,locations)["ruleDetails"][FIRST]["code"][0]["snippet"])
            self.assertEqual("",progress_store.project(db)["ruleDetails"][FIRST]["code"][0]["snippet"])
            wrong = {FIRST:[source|dict(revision="9"*40)]}
            self.assertEqual("",progress_store.project(db,wrong)["ruleDetails"][FIRST]["code"][0]["snippet"])

    def test_named_branches_require_a_unique_assignment_and_guard_in_the_same_method(self):
        self.assertEqual(set(alert_context.BASES), set(rule_sources.BRANCHES))
        for basis, (suffix, method, guard) in rule_sources.BRANCHES.items():
            with self.subTest(basis=basis):
                path, = (str(p.relative_to(ROOT)) for p in (ROOT/"java-agent").glob("*/**/src/main/java/io/ohmyrasp/agent/"+suffix))
                lines = (ROOT / path).read_text().splitlines()
                found, = [v for v in rule_sources._branches(path, lines) if v[0] == basis]
                _, start, end = found
                self.assertIn(guard, lines[start-1])
                self.assertIn('"' + basis + '"', lines[end-1])
                for altered in (lines[:end] + [lines[end-1]] + lines[end:],
                                lines[:end-1] + [" // " + lines[end-1]] + lines[end:],
                                lines[:start] + ["  }"] + lines[start:]):
                    self.assertNotIn(basis, [v[0] for v in rule_sources._branches(path, altered)])

    def test_builds_of_the_older_agents_show_where_those_agents_recorded_the_reason(self):
        basis = "script_evaluation"
        (older, older_method, older_guard), (suffix, method, guard) = (
            rule_sources.OLDER_BRANCHES[basis], rule_sources.BRANCHES[basis])
        def source(name, condition):
            return "\n".join([f"  static Finding {name}() {{", f"    if ({condition}) {{",
                              f'      return new Finding("{basis}");', "    }", "  }"])
        shared, agent = (f"java-agent/{module}/src/main/java/io/ohmyrasp/agent/" for module in ("shared", "agents/java21"))
        present = agent + suffix, source(method, guard)
        previous = shared + older, source(older_method, older_guard)
        rules = alert_context.BASES[basis].rules
        for bodies, expected in (((present,), present[0]), ((previous, present), previous[0]), ((present, previous), previous[0])):
            with self.subTest(files=[path for path, _ in bodies]), \
                    patch.object(rule_sources, "_bodies", return_value=[(p, b.encode()) for p, b in bodies]):
                found = rule_sources._lookup.__wrapped__("repository", "4"*40, tuple((rule, rule) for rule in rules))
            for rule in rules:
                self.assertEqual([expected], [row["path"] for row in found[rule] if row.get("basis") == basis])

    def test_reason_comparisons_are_not_assignment_sites(self):
        basis = "script_evaluation"
        suffix, method, guard = rule_sources.BRANCHES[basis]
        path = "java-agent/shared/src/main/java/io/ohmyrasp/agent/" + suffix
        lines = [f"  static Finding {method}() {{", f"    if ({guard}) {{",
                 f'      held = new Finding("{basis}");', "    }",
                 f'    if ("{basis}" .equals (held.decisionBasis)) return null;', "  }"]
        self.assertEqual([(basis, 2, 3)], list(rule_sources._branches(path, lines)))
        del lines[2]
        self.assertEqual([], list(rule_sources._branches(path, lines)))

    def test_show_only_current_conditions_and_reuse_overlapping_code_without_mutating_the_cache(self):
        data = demo()
        rule = "script_runtime"
        data["rules"][rule] = dict(hook="command")
        data["checkFacts"] = analysis_catalogue.checks(data["rules"])
        path = "java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/ProcessDetector.java"
        general = dict(revision="4"*40, path=path, line=10, end_line=20, content_sha256="c"*64, snippet="GENERAL")
        condition = dict(general, line=40, end_line=46, basis="script_evaluation", snippet="CONDITION")
        locations = {rule: [general, condition]}

        def sources():
            with closing(progress_store.build_database(data, locations=locations)) as db:
                self.assertNotIn(b"CONDITION", db.serialize())
                return progress_store.project(db, locations)["ruleDetails"][rule]["code"]

        self.assertEqual(["GENERAL"], [s["snippet"] for s in sources()])
        context = dict(rule=rule, operation="git-version", count=1, located=0, suites=0, tests=0,
                       bases={"script_evaluation": 1})
        data["builds"][BUILD][APP] = [pair(verdict="recorded-only", events=1,
            rules=[dict(id=rule, action="log", count=1)], junitOutput=dict(contexts=[context]))]
        self.assertEqual(["CONDITION", "GENERAL"], [s["snippet"] for s in sources()])
        condition.update(line=11, end_line=15)
        combined, = sources()
        self.assertEqual("GENERAL", combined["snippet"])
        self.assertIn("Groovy", combined["condition"])
        self.assertEqual("script_evaluation", combined["conditionKey"])
        condition.update(line=10, end_line=21)
        larger, = sources()
        self.assertEqual("CONDITION", larger["snippet"])
        self.assertEqual(21, larger["endLine"])
        self.assertNotIn("basis", general)
        context.pop("bases")
        self.assertNotIn("condition", sources()[0])
