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
            "ok": True,
            "metrics": {
                "false_positives": 1,
                "rule_cases_divergences": 58,
                "backport_hooks_code_bytes": 21330,
            },
        }
        deltas = rasp_loop.apply_comparison(curr, prev)
        by_metric = {d["metric"]: d["status"] for d in deltas}
        self.assertEqual(by_metric["false_positives"], "REGRESSED")
        self.assertEqual(by_metric["rule_cases_divergences"], "IMPROVED")
        self.assertEqual(by_metric["backport_hooks_code_bytes"], "HELD")
        # Overall verdict must flip to False so text, JSON, and exit code agree.
        self.assertFalse(curr["ok"])
        self.assertTrue(curr["comparison_regressed"])


if __name__ == "__main__":
    unittest.main()
