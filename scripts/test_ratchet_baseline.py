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

    def test_strip_comments_preserves_double_slash_inside_string_literals(self):
        short_url = 'String u = "https://a";\n'
        long_url = 'String u = "https://much-longer-example.invalid/path";\n'
        self.assertGreater(
            rb.strip_comments_to_code_bytes(long_url, ".java"),
            rb.strip_comments_to_code_bytes(short_url, ".java"),
        )
        block_marker = 'String s = "/* not a comment */";\n'
        self.assertEqual(
            rb.strip_comments_to_code_bytes(block_marker, ".java"),
            len(block_marker.strip().encode("utf-8")),
        )

    def test_blank_strings_ignores_instanceof_inside_string_literals(self):
        code = 'String msg = "x instanceof String"; /* a instanceof B */ // c instanceof D\n'
        stripped = rb._strip_c_style_comments(code, blank_strings=True)
        self.assertNotIn("instanceof", stripped)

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

    def test_check_monotonic_rejects_raised_ceiling_and_deleted_key(self):
        base = {
            "code_bytes": {"a.java": 100, "b.go": 200},
            "invariants": {"fp_report_false_positives": 0},
        }
        raised = {
            "code_bytes": {"a.java": 150},
            "invariants": {"fp_report_false_positives": 0},
        }
        violations = rb.check_monotonic_against(base, raised)
        self.assertEqual(len(violations), 2)
        self.assertTrue(any("raised" in v and "a.java" in v for v in violations))
        self.assertTrue(any("deleted" in v and "b.go" in v for v in violations))

        tightened = {
            "code_bytes": {"a.java": 90, "b.go": 200, "c.rs": 300},
            "invariants": {"fp_report_false_positives": 0},
        }
        self.assertEqual(rb.check_monotonic_against(base, tightened), [])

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
