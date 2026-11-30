"""Unit tests for scripts/ratchet_baseline.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ratchet_baseline as rb  # noqa: E402


class RatchetBaselineTest(unittest.TestCase):
    def test_strip_comments_ignores_comment_only_edits(self):
        with_comments = """
        // header comment
        /* block
           comment */
        public class Foo {
            int x = 1; // inline
        }
        """
        without_comments = "public class Foo {\nint x = 1;\n}"
        self.assertEqual(
            rb.strip_comments_to_code_bytes(with_comments, ".java"),
            rb.strip_comments_to_code_bytes(without_comments, ".java"),
        )

    def test_evaluate_flags_growth_and_reports_prunable(self):
        baseline = {
            "code_bytes": {"a.java": 100, "b.go": 200},
            "invariants": {"fp_report_false_positives": 0},
        }
        measured = {
            "code_bytes:a.java": 105,
            "code_bytes:b.go": 180,
            "invariant:fp_report_false_positives": 0,
        }
        failures, prunable = rb.evaluate(baseline, measured)
        self.assertEqual(len(failures), 1)
        self.assertIn("a.java", failures[0])
        self.assertEqual(len(prunable), 1)
        self.assertIn("b.go", prunable[0])

    def test_prune_only_tightens_never_raises(self):
        baseline = {
            "code_bytes": {"a.java": 100, "b.go": 200},
            "invariants": {"rule_cases_divergences": 50},
        }
        measured = {
            "code_bytes:a.java": 120,
            "code_bytes:b.go": 150,
            "invariant:rule_cases_divergences": 40,
        }
        updated, changed = rb.prune_baseline(baseline, measured)
        self.assertEqual(changed, 2)
        self.assertEqual(updated["code_bytes"]["a.java"], 100)
        self.assertEqual(updated["code_bytes"]["b.go"], 150)
        self.assertEqual(updated["invariants"]["rule_cases_divergences"], 40)

    def test_live_repo_ratchets_are_green(self):
        import json
        baseline = json.loads(rb.RATCHETS_FILE.read_text(encoding="utf-8"))
        measured = rb.collect_metrics(rb.ROOT, baseline)
        failures, _ = rb.evaluate(baseline, measured)
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
