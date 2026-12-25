"""Only synthetic, inert input is used in these stream attribution tests."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cohort_audit import digest, encode
import detector_operands as operands
import detector_replay
import protocol_types as types


class OperandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.jar = self.root / "reference.jar"
        self.jar.write_bytes(b"reference")
        build = digest(self.jar.read_bytes())
        jar = digest(b"the older agent that wrote the streams")
        self.checks = self.root / ("sha256-" + build) / "checks"
        self.case = "advisory/example/read.sh"
        self.rule = "java11_script_engine_runtime_execution"
        self.event = dict(kind="detection", algorithm=self.rule, hook="ScriptEngine.eval", action="block",
                          details=dict(script="private\nmonthly total"))
        self.item = dict(rule=self.rule, source="first", basis=None, archived_action="block", shared=False, count=2)
        self.report = dict(candidate_sha256=build, archived_jar_sha256=jar,
                           cohort={"example/read.sh": dict(observations=[self.item])})
        self.record = dict(gaps=[[self.rule, "unsupported", 2], [self.rule, "mismatch", 3]], checks=[])
        self.fixture = dict(reference_sha256=build, cases={self.case: {}}, runner_findings=dict(jar_sha256=jar),
                            expected={}, detectors=dict(schema=1, cases={self.case: self.record}, streams={}, inputs={}))
        self.pin()
        location = patch.object(operands.project_storage, "project_path", return_value=self.root)
        location.start()
        self.addCleanup(location.stop)

    def pin(self):
        raw = encode(self.report)
        path = self.checks / "retained-policy-comparison/comparison.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        self.fixture["advisory_report_sha256"] = digest(raw)
        raw = encode(self.event) * 2
        self.source = self.checks / "advisory-observations/objects" / digest(raw)
        self.source.parent.mkdir(parents=True, exist_ok=True)
        self.source.write_bytes(raw)
        self.fixture["detectors"]["streams"][digest(b"first")] = digest(raw)

    def attach(self):
        with patch.object(detector_replay, "run", side_effect=lambda j, b, data, *_: {k: v[3] for k, v in data.items()}):
            operands.attach(self.fixture, self.jar, "java")

    def test_legacy_selection_and_unknown_version(self):
        self.attach()
        prior = operands.resolve(self.fixture)
        self.fixture["recorded_operands"]["schema"] = 1
        self.assertEqual(operands.resolve(self.fixture), prior)
        for version in [True, 3, "2"]:
            self.fixture["recorded_operands"]["schema"] = version
            with self.assertRaises(ValueError):
                operands.resolve(self.fixture)

    def test_protocol_selection_binds_original_name_rule_and_control(self):
        name = "org.springframework.context.example.TestDocument"
        self.item.update(rule=types.RECORDED, basis="non_throwable_constructor")
        self.event.update(algorithm=types.RECORDED, hook="OpenWire.createThrowable",
                          details={"class": name, "decision_basis": self.item["basis"]})
        self.record["gaps"] = [[types.RECORDED, "unsupported", 2]]
        self.pin()
        self.assertEqual(operands.recover(self.fixture, types=False), ({}, {}))
        self.attach()
        self.assertEqual(self.record["gaps"], [])
        self.assertEqual({v[2] for v in operands.resolve(self.fixture).values()}, {name, types.CONTROL})
        self.assertNotIn(name, json.dumps(self.fixture))
        self.assertEqual({r[2]: r[4] for r in self.record["checks"]}, {"archived-event": 2, "control": 1})
        for invalid in (types.CONTROL, "org.example.Other", "java.lang.String", name + "\tother", name + ".class/"):
            self.assertIsNone(types.literal(dict(self.event, details=dict(self.event["details"], **{"class": invalid}))))
        for change in (dict(hook="other"), dict(action="log"), dict(algorithm="other"),
                       dict(details={"class": name}), dict(details=dict(self.event["details"], operand="partial"))):
            self.assertIsNone(types.literal(dict(self.event, **change)))
        self.fixture["recorded_operands"]["schema"] = 1
        with self.assertRaises(ValueError):
            operands.resolve(self.fixture)

    def test_replay_reopens_sources_and_counts_normal_controls_separately(self):
        self.attach()
        self.assertNotIn("private", json.dumps(self.fixture))
        self.assertEqual(self.record["gaps"], [[self.rule, "mismatch", 3]])
        self.assertEqual({r[2]: r[4] for r in self.record["checks"]}, {"archived-event": 2, "control": 1})
        with patch.object(detector_replay, "run", side_effect=lambda j, b, data, *_: dict.fromkeys(data, "-")) as run:
            results, _ = detector_replay.replay("java", self.jar, self.fixture, [self.case], None)
            self.assertIn("private\nmonthly total", [v[2] for v in run.call_args.args[2].values()])
            self.assertEqual(len(results[self.case]["changed"]), 1)
        self.source.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            operands.resolve(self.fixture)

    def test_no_cross_case_reuse_or_missing_control(self):
        self.attach()
        for change in ("control", "origin", "count", "expectation", "leak", "proof"):
            doc = deepcopy(self.fixture)
            rows = doc["detectors"]["cases"][self.case]["checks"]
            src = next(r for r in rows if r[2] == "archived-event")
            if change == "control":
                rows[:] = [src]
            elif change == "origin":
                src[3] = "a"*64
            elif change == "count":
                src[4] += 1
            elif change == "expectation":
                doc["detectors"]["inputs"][src[0]][3] = "-"
            elif change == "leak":
                doc["detectors"]["inputs"][src[0]][2] = "private"
            else:
                del doc["recorded_operands"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                operands.resolve(doc)

    def test_count_action_shared_and_extra_owners_cannot_supply_evidence(self):
        for change in (dict(count=1), dict(archived_action="log"), dict(basis="other"), dict(shared=True)):
            with patch.dict(self.item, change):
                self.pin()
                self.assertEqual(operands.recover(self.fixture), ({}, {}))
        self.report["cohort"]["other/report.sh"] = dict(observations=[self.item])
        self.fixture["cases"]["advisory/other/report.sh"] = {}
        self.pin()
        self.assertEqual(operands.recover(self.fixture), ({}, {}))

    def test_operand_length_is_java_utf16_and_does_not_fill_in_missing_characters(self):
        fields = dict(input_field="item", input_value="a\U0001f600", operand="lookup, 3 chars",
                      decision_basis="url_scheme_selection")
        event = dict(self.event, algorithm="java8_jndi_remote_lookup", hook="InitialContext.lookup", details=fields)
        self.assertEqual(operands.literal(event)[:3], ("8", "lookup-field", "a\U0001f600"))
        for change in (dict(operand="lookup, 2 chars"), dict(operand="other, 3 chars"), dict(decision_basis=None),
                       dict(input_field="***"), dict(input_value="a"*256, operand="lookup, 256 chars")):
            self.assertIsNone(operands.literal(dict(event, details=fields | change)))
        for value in ("[redacted]", "x"*1200, "sample...", "\n", "x\0y", "x\ry"):
            self.assertIsNone(operands.literal(dict(self.event, details=dict(script=value))))
        self.assertIsNone(operands.literal(dict(self.event, hook="unrelated")))

    def test_calibration_rejects_either_wrong_control_or_missing_positive(self):
        for result in ("-", self.rule):
            with patch.object(detector_replay, "run", side_effect=lambda j, b, data: dict.fromkeys(data, result)):
                with self.assertRaisesRegex(ValueError, "reference agent did not confirm"):
                    operands.attach(self.fixture, self.jar, "java")
            self.assertFalse(self.record["checks"])
