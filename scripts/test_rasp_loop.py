"""Unit tests for scripts/rasp-loop.py scorecard parsing and regression comparison."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("rasp_loop", Path(__file__).resolve().parent / "rasp-loop.py")
rasp_loop = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(rasp_loop)


class RaspLoopTest(unittest.TestCase):
    def test_parse_fp_from_output(self):
        out = "| **Overall** | **206** | **0** | **0.0%** |"
        self.assertEqual(rasp_loop.parse_fp_from_output(out), (206, 0))
        self.assertEqual(rasp_loop.parse_fp_from_output("no table"), (None, None))

    def test_compare_scorecards_flags_regression_and_improvement(self):
        prev = {
            "metrics": {
                "false_positives": 0,
                "rule_cases_divergences": 62,
                "backport_hooks_code_bytes": 21330,
            }
        }
        curr = {
            "metrics": {
                "false_positives": 1,
                "rule_cases_divergences": 58,
                "backport_hooks_code_bytes": 21330,
            }
        }
        deltas = {d["metric"]: d["status"] for d in rasp_loop.compare_scorecards(prev, curr)}
        self.assertEqual(deltas["false_positives"], "REGRESSED")
        self.assertEqual(deltas["rule_cases_divergences"], "IMPROVED")
        self.assertEqual(deltas["backport_hooks_code_bytes"], "HELD")


if __name__ == "__main__":
    unittest.main()
