"""An example, a recorded rule decision and a full application test answer different questions."""
from unittest import TestCase
from unittest.mock import patch
from types import SimpleNamespace
import json
import io
import contextlib
import tempfile
from pathlib import Path

import acceptance_layers
import coverage_data
import detector_inputs
import detector_replay
import offline_acceptance as offline
import stages
import verification_plan
import protection_result


def example(stage, status="equal", positive=False):
    row = dict(behavior="unverified", replay_status="no-input", comparisons=0, rules=[], changed_pairs=[])
    if stage == "recordings":
        row.update(comparisons=8, rules=["r"], replay_status="equal")
    if positive:
        row["request_rule_controls"] = {"rules": {"r": {"positive": 1, "benign": 1}}, "failed": []}
    hooks = { "a": {"namespaces": {"javax": {"comparisons": 1, "differences": []}}}} if stage == "components" else {}
    if stage == "full":
        row["behavior"] = "clean"
    acceptance_layers.combine({"a":row}, {}, {}, hooks)
    if status == "changed":
        row["replay_status"] = status
        row["layers"]["hook"] = dict(status=status, comparisons=1, differences=1)
    return row


class PlanTest(TestCase):
    def test_observed_detection_and_prevention_answer_different_questions(self):
        for question, action, expected in (
                ("detection", "log", "passed"), ("prevention", "log", "changed"),
                ("detection", "block", "passed"), ("prevention", "block", "passed"),
                ("detection", "miss", "changed"), ("prevention", "miss", "changed"),
                ("prevention", None, "needs_evidence")):
            with self.subTest(question=question, outcome=action):
                def run(stage, names):
                    row = example(stage)
                    if stage == "full" and action:
                        row["measurement"] = {"action": action, "digest": "1" * 64}
                    return {"advisory/demo": row}

                result = verification_plan.exercise({"advisory/demo": "collected"}, question, run)
                item = result["advisory/demo"]
                self.assertEqual(expected, item["status"])
                self.assertEqual("full", item["steps"][-1]["stage"])
                self.assertEqual(action, item.get("measurement", {}).get("action"))

    def test_lookup_requires_current_measurement_and_unambiguous_issue(self):
        script = "report/java11.sh"
        key, build = "advisory/" + script, "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)
            pack = archive / "candidates" / ("sha256-" + "b"*64) / "checks/offline-acceptance/pack.json"
            doc = dict(schema=1, run_id="20261212T110000Z", script=script, script_sha256="e"*64, agent_sha256=build,
                       baseline_confirmed=True, protected_step_completed=True, events_complete=True, prevented=True,
                       events=[dict(phase="test", algorithm="example_check", action="block")])
            raw = json.dumps(doc).encode()
            digest = offline.sha(raw)
            (archive / "observations").mkdir()
            (archive / "observations" / (digest+".json")).write_bytes(raw)
            summary = archive / "summary.json"
            summary.write_text(json.dumps(dict(meta=dict(run_id=doc["run_id"]), results=[
                dict(script=script, agent_sha256=build, status="passed", protection_sha256=digest)])))
            identifiers = ["CVE-2000-1000"]
            catalogue = ({}, {coverage_data.script_id(script):dict(ids=identifiers)},
                         {script:dict(scriptSha=doc["script_sha256"],rules=["example_check"])})
            with patch.object(coverage_data, "registry", return_value=({}, {"example_check":"example_check"})), \
                 patch.object(coverage_data, "scenario_catalogue", return_value=catalogue), \
                 patch.object(coverage_data, "runner_summaries", return_value=[summary]):
                self.assertEqual({key:dict(action="block", digest=digest)},
                                 protection_result.current(pack, build, [key]))
                self.assertEqual({}, protection_result.current(pack, "c"*64, [key]))
                identifiers.append("CVE-2000-1001")
                self.assertEqual({}, protection_result.current(pack, build, [key]))

    def test_onboarding_precedes_verification(self):
        def unexpected(*_):
            self.fail("Do not try inferred checks on an application with no previous input")
        result = verification_plan.exercise({"new": "missing", "boundary": "setup", "stale": "different",
                                             "failed_setup": "incomplete"}, "behavior", unexpected)
        self.assertEqual({r["status"] for r in result.values()}, {"collect_first"})
        self.assertTrue(all(not r["steps"] for r in result.values()))

    def test_partial_or_unrelated_runs_cannot_supply_an_original_pair(self):
        prior = dict(status="clean", paired=True, receipt_sha256="f" * 64,
                     phase_sha256={"baseline": "a" * 64, "block": "b" * 64})
        self.assertEqual("collected", stages.capture("app/demo", prior))
        for bad in (dict(status="different-agent"), dict(status="incomplete-test-steps"),
                    dict(status="different-workload"), dict(phase_sha256={"baseline": "a" * 64})):
            self.assertEqual("missing", stages.capture("app/demo", prior | bad))

    def test_a_basic_rule_control_stops_immediately_without_upgrading_other_cases(self):
        visited = []
        def execute(stage, selected):
            visited.append((stage, selected))
            return {k: example(stage, positive=k=="covered") for k in selected}
        result = verification_plan.exercise({"covered":"collected","other":"collected"}, "rule", execute)
        self.assertEqual(visited, [("examples", ["covered", "other"]), ("recordings", ["other"])])
        self.assertEqual("passed", result["covered"]["status"])
        self.assertEqual("needs_evidence", result["other"]["status"])

    def test_enough_context_depends_on_the_question(self):
        for question, order in (("decision", 2), ("component", 3), ("behavior", 4)):
            with self.subTest(question=question):
                def execute(stage, _):
                    return {"a": example(stage, positive=stage=="examples")}
                outcome = verification_plan.exercise({"a": "collected"}, question, execute)["a"]
                self.assertEqual("passed", outcome["status"])
                self.assertEqual(list(stages.STAGES[:order]), [x["stage"] for x in outcome["steps"]])

    def test_a_difference_stops_only_the_failing_case(self):
        seen = []
        def execute(stage, ids):
            seen.append(ids)
            return {v: example(stage, "changed" if stage=="components" and v=="b" else "equal") for v in ids}
        results = verification_plan.exercise({"a": "collected","b": "collected"}, "behavior", execute)
        self.assertEqual("changed", results["b"]["status"])
        self.assertEqual(["a"], seen[-1])
        with self.assertRaisesRegex(ValueError, "scope"):
            verification_plan.exercise({"a":"collected"}, "behavior", lambda *_:{})

    def test_stage_dispatch_does_not_load_unrelated_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            name = "app/report"
            folder = Path(tmp)
            jar = folder / "agent.jar"
            jar.write_bytes(b"test build")
            roster = {name:dict(status="clean", observations=["rule|"], paired=True, tests=1, blocked=0)}
            corpus = detector_inputs.Corpus(roster)
            for source in ("test-class", "archive-read"):
                corpus.add(name, "rule", source, "f"*64, "read", source, "-")
            pack = dict(schema=1, reference_sha256=offline.sha(jar.read_bytes()), cases=roster,
                        smoke={}, expected={}, detectors=corpus.document())
            raw = json.dumps(pack).encode()
            path = folder / (offline.sha(raw)+".json")
            path.write_bytes(raw)
            args = SimpleNamespace(pack=path, jar=jar, rule=None, case=[name], gate="behavior", java="java")
            with patch.object(detector_replay, "run", side_effect=lambda _j,_b,table: {k:"-" for k in table}) as run, \
                 patch.object(offline, "policy_table") as policy, \
                 patch.object(offline.archive_reads, "replay", return_value={}) as hooks:
                for step in ("examples", "full", "components"):
                    args.stage = step
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        code = offline.check(args)
                    report = json.loads(output.getvalue())
                    self.assertEqual("stage", report["selection"])
                    self.assertEqual(2 if step=="components" else 0, code)
                self.assertEqual(1, run.call_count)
                self.assertEqual(["test-class"], [v[2] for v in run.call_args.args[2].values()])
                hooks.assert_called_once()
                policy.assert_not_called()
                args.publish = True
                with self.assertRaisesRegex(ValueError, "full"):
                    offline.check(args)
