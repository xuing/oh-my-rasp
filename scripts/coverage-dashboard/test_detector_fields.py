"""Synthetic records exercise provenance, data minimization and independent controls."""
from copy import deepcopy
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from cohort_audit import digest, encode
import detector_fields as fields
import detector_replay as replay
import runner_findings


class FieldTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()
        self.jar = self.folder / "reference.jar"
        self.jar.write_bytes(b"reference")
        self.archive = self.folder / "records.tar.zst"
        self.case = "advisory/example/list.sh"
        self.rule = "java8_request_expression_parameter"
        self.event = dict(kind="detection", algorithm=self.rule, hook="HttpServlet.service", action="block",
                          details={"input_field": "name", "input_value": "private report"}, timestamp=1)
        raw = encode(self.event) * 2 + encode(dict(self.event, timestamp=2))
        summary = encode(dict(results=[dict(script="example/list.sh", fingerprint="a" * 24, status="failed",
                                            log_file="/run/logs/example__list.sh.log")]))
        with tarfile.open(self.archive, "w") as out:
            for path, blob in [("run/summary.json", summary), ("run/logs/example__list.sh.log", raw)]:
                info = tarfile.TarInfo(path)
                info.size = len(blob)
                out.addfile(info, io.BytesIO(blob))
        # The production reader verifies the compressed bytes before streaming.
        import subprocess
        subprocess.run(["zstd", "-q", "-f", str(self.archive), "-o", str(self.folder / "compressed")], check=True)
        (self.folder / "compressed").replace(self.archive)
        jar = digest(b"the older agent that wrote the log")
        source = dict(log_sha256=digest(raw), summary_sha256=digest(summary), fingerprint="a" * 24,
                      status="failed", decisions=runner_findings.observations(raw))
        runner = dict(schema=1, jar_sha256=jar, archive_sha256=digest(self.archive.read_bytes()),
                      shards=[digest(summary)], cases={self.case: source})
        self.fixture = dict(reference_sha256=digest(self.jar.read_bytes()),
                            cases={self.case: dict(status="failed", observations=[self.rule + "|"],
                             historical_runner=dict(jar_sha256=jar, fingerprint="a" * 24))},
                            expected={self.rule+"|":{"4":[True, "request_expression_parameter"]}},
                            runner_findings=runner, detectors=dict(schema=1, cases={self.case: dict(checks=[], gaps=[])},
                                                                 inputs={}))
        home = patch.object(fields.project_storage, "project_path", return_value=self.folder)
        home.start()
        self.addCleanup(home.stop)

    @staticmethod
    def reproduce(java, jar, inputs, classes=None):
        return {k: v[3] for k, v in inputs.items()}

    def attach(self, test=None):
        with patch.object(replay, "run", side_effect=test or self.reproduce):
            return fields.attach(self.fixture, self.archive.name, self.jar, "java")

    def test_one_detector_input_and_one_control_with_duplicate_prints(self):
        selected = self.attach()
        self.assertEqual({row[2]:row[-1] for row in selected[self.case]}, {"archived-event": 2, "control": 1})
        self.assertNotIn("private report", json.dumps(self.fixture))
        self.assertTrue(all(v[2] is None for v in self.fixture["detectors"]["inputs"].values()))
        with patch.object(replay, "run", side_effect=self.reproduce) as checker:
            result, detail = replay.replay("java", self.jar, self.fixture, [self.case], None)
            self.assertEqual(2, detail["distinct_inputs"])
            self.assertEqual(2, result[self.case]["occurrences"])
            self.assertIn("name\tprivate report", [v[2] for v in checker.call_args.args[2].values()])
            self.assertNotIn("private report", json.dumps(result))

    def test_candidate_mismatch_is_retained_even_if_old_rule_reproduces(self):
        self.attach()
        with patch.object(replay, "run", side_effect=lambda j, b, samples, *_: dict.fromkeys(samples, "-")):
            cases, _ = replay.replay("java", self.jar, self.fixture, [self.case], None)
        self.assertEqual(1, len(cases[self.case]["changed"]))

    def test_incomplete_and_redacted_values_never_enter_the_reader(self):
        for value in (None, "", " ", "[redacted]", "***", "summary...", "name\tvalue",
                      "name\nvalue", "a" * 256, "\U0001F600" * 128):
            self.assertIsNone(fields.field(dict(self.event, details=dict(input_field="field", input_value=value))))
        for change in (dict(details={"operand": "field, 7 chars"}), dict(hook="wrong"), dict(action="log"),
                       dict(details=dict(input_field="f"*64, input_value="column"))):
            self.assertIsNone(fields.field(dict(self.event, **change)))
        statement = dict(self.event, algorithm="java8_sql_derby_code_execution", hook="Statement.execute")
        self.assertIsNone(fields.field(dict(statement, details={"query": "x"*1200})))
        self.assertEqual("derby-statement", fields.field(dict(statement, details={"query": "select 1"}))[0])
        config = dict(self.event, algorithm="java8_request_dynamic_script_config", hook="HttpServlet.requestBody")
        self.assertEqual("config-field", fields.field(config)[0])

    def test_unreproduced_original_stays_missing(self):
        selected = self.attach(lambda j, b, samples: dict.fromkeys(samples, "-"))
        self.assertEqual({}, selected)
        self.assertEqual({}, fields.resolve(self.fixture))
        self.assertEqual([[self.rule, "incomplete", 2]], self.fixture["detectors"]["cases"][self.case]["gaps"])

    def test_only_the_reference_jar_may_confirm_the_fields(self):
        self.jar.write_bytes(b"another build")
        with self.assertRaisesRegex(ValueError, "reference JAR"):
            self.attach()

    def test_false_positive_in_the_original_control_stops_import(self):
        with self.assertRaises(ValueError):
            self.attach(lambda j, b, samples: dict.fromkeys(samples, "unexpected"))

    def test_cross_case_source_count_or_control_change_is_rejected(self):
        self.attach()
        for i, replace in ((1, "wrong"), (2, "test-class"), (3, "7"*64), (4, 8)):
            data = deepcopy(self.fixture)
            data["detectors"]["cases"][self.case]["checks"][0][i] = replace
            with self.assertRaises(ValueError):
                fields.resolve(data)
        data = deepcopy(self.fixture)
        data["detectors"]["cases"][self.case]["checks"].pop()
        with self.assertRaises(ValueError):
            fields.resolve(data)
        data["detectors"]["cases"][self.case]["checks"].clear()
        with self.assertRaises(ValueError):
            replay.replay("java", self.jar, data, [self.case], None)
        for field, change in (("log_sha256", "b"*64), ("summary_sha256", "b"*64)):
            data = deepcopy(self.fixture)
            data["runner_findings"]["cases"][self.case][field] = change
            with self.assertRaises(ValueError):
                fields.resolve(data)
        self.archive.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum"):
            fields.resolve(self.fixture)
