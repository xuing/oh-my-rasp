import contextlib
import io
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import offline_acceptance as replay


class AcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.jar = self.root / "agent.jar"
        self.jar.write_bytes(b"reference")
        self.golden = {"rule|": {str(i): [True, "rule", "LOG"] for i in range(8)}}
        self.pack = {
            "schema": 1, "reference_sha256": replay.sha(b"reference"), "smoke": {},
            "cases": {"app/report": {"status": "recorded-only", "paired": True, "tests": 2, "blocked": 0, "observations": ["rule|"]},
                      "advisory/example": {"status": "passed", "observations": [], "shared_sources": True}},
            "expected": self.golden,
        }

    def run_cases(self, cases, table, gate="behavior", rule=None):
        data = json.dumps(self.pack).encode()
        path = self.root / (replay.sha(data) + ".json")
        path.write_bytes(data)
        with patch.object(replay, "policy_table", return_value=table), contextlib.redirect_stdout(io.StringIO()) as out:
            code = replay.check(SimpleNamespace(jar=self.jar, java="java", pack=path, case=cases, gate=gate, rule=rule))
        return code, json.loads(out.getvalue())

    def test_changed_candidate_cannot_inherit_application_result(self):
        self.assertEqual(0, self.run_cases(["app/report"], self.golden)[0])
        self.jar.write_bytes(b"new candidate")
        code, result = self.run_cases(["app/report"], self.golden)
        self.assertEqual(2, code)
        self.assertEqual("unverified", result["cases"]["app/report"]["behavior"])

    def test_changed_policy_reports_scenario_even_on_new_jar(self):
        current = json.loads(json.dumps(self.golden))
        current["rule|"]["6"][-1] = "BLOCK"
        self.jar.write_bytes(b"changed")
        code, result = self.run_cases(["app/report"], current)
        self.assertEqual(1, code)
        self.assertEqual(["rule|"], result["cases"]["app/report"]["changed_pairs"])
        self.assertEqual("BLOCK", result["changes"]["rule|"]["6"]["candidate"][-1])

    def test_missing_advisory_inputs_preserve_uncertainty(self):
        code, result = self.run_cases(["advisory/example"], {})
        self.assertEqual(2, code)
        row = result["cases"]["advisory/example"]
        self.assertEqual(("no-input", "unverified", True), (row["policy"], row["behavior"], row["shared_sources"]))

    def test_replay_gate_can_pass_across_builds_without_claiming_behavior(self):
        self.jar.write_bytes(b"new")
        code, result = self.run_cases(None, self.golden, gate="replay", rule="rule")
        self.assertEqual(0, code)
        self.assertEqual(["app/report"], list(result["cases"]))
        self.assertEqual("unverified", result["cases"]["app/report"]["behavior"])
        self.assertEqual(2, self.run_cases(["advisory/example"], {}, gate="replay")[0])

    def test_direct_jetty_hook_catches_a_regression_without_a_formal_pair(self):
        fixture = {"expected": [["allow", "source_webroot"], ["allow", "source_webroot"]]}
        fixture["expected_events"] = [["log", "source_webroot"]]
        self.pack["jetty"] = fixture
        self.pack["cases"]["app/jetty"] = {"status": "not-run", "observations": [], "paired": False}
        with patch.object(replay.jetty_fixture, "replay", return_value=(fixture["expected"], fixture["expected_events"])):
            code, result = self.run_cases(None, {}, gate="replay", rule="writeFile_script")
        self.assertEqual(0, code)
        self.assertEqual("unverified", result["cases"]["app/jetty"]["behavior"])
        with patch.object(replay.jetty_fixture, "replay", return_value=([fixture["expected"][0], ["block", "webroot_script"]], [])):
            code, result = self.run_cases(["app/jetty"], {}, gate="replay")
        self.assertEqual(1, code)
        self.assertEqual(2, result["cases"]["app/jetty"]["fixture_write_hook"]["differences"][0]["write"])

        with patch.object(replay.jetty_fixture, "replay", return_value=(fixture["expected"], [])):
            code, result = self.run_cases(["app/jetty"], {}, gate="replay")
        self.assertEqual(1, code)
        self.assertEqual([], result["cases"]["app/jetty"]["fixture_write_hook"]["candidate_events"])

    def test_timeout_fails_closed(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = replay.bounded_command([sys.executable, "-c", "import time; time.sleep(10)"], 0.1)
        self.assertEqual(3, status)
        self.assertEqual("timeout", json.loads(out.getvalue())["status"])

    def test_tamper_fails_before_replay(self):
        path = self.root / ("0" * 64 + ".json")
        path.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Digest mismatch"):
            replay.read_bound(path, path.stem)
