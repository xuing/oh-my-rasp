"""A confirmed alert, a sampled method and a rule association have distinct meanings."""
from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest

import analysis_catalogue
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
        self.assertEqual(len(methods),len(set(methods)))
        code = "\n".join(f.read_text() for f in (ROOT/"java-agent/agents").glob(
            "java*/src/main/java/io/ohmyrasp/agent/*/*RaspHooks.java"))
        self.assertFalse([method for method in methods if method+"(" not in code])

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
