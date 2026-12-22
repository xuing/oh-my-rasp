"""Unit tests for scripts/ratchet_baseline.py."""
from __future__ import annotations

import subprocess
import sys
import tempfile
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

    def test_check_monotonic_allows_git_rename_without_raising_ceiling(self):
        base = {
            "code_bytes": {"old/a.java": 100},
            "invariants": {"fp_report_false_positives": 0},
        }
        renamed_tight = {
            "code_bytes": {"new/a.java": 95},
            "invariants": {"fp_report_false_positives": 0},
        }
        self.assertEqual(
            rb.check_monotonic_against(base, renamed_tight, renames={"old/a.java": "new/a.java"}),
            [],
        )
        renamed_raised = {
            "code_bytes": {"new/a.java": 105},
            "invariants": {"fp_report_false_positives": 0},
        }
        violations = rb.check_monotonic_against(
            base, renamed_raised, renames={"old/a.java": "new/a.java"}
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("raised", violations[0])

    def test_a_directory_measures_its_largest_source_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod = root / "pkg"
            mod.mkdir()
            (mod / "a.rs").write_text("fn a() {}\n", encoding="utf-8")
            (mod / "b.rs").write_text("fn b() { let longer = 1; }\n", encoding="utf-8")
            (mod / "tests.rs").write_text("fn big_test() { let x = 1; }\n", encoding="utf-8")
            (mod / "catalogue_gen.go").write_text("package pkg\nvar Generated = 123456\n", encoding="utf-8")
            self.assertEqual(rb.measure_code_bytes(root, "pkg/"), rb.measure_code_bytes(root, "pkg/b.rs"))

    def test_prune_leaves_directory_ceilings(self):
        baseline = {"code_bytes": {"pkg/": 100, "pkg/a.rs": 100}}
        measured = {"code_bytes:pkg/": 60, "code_bytes:pkg/a.rs": 60}
        self.assertEqual(rb.evaluate(baseline, measured), ([], ["code_bytes:pkg/a.rs (100 -> 60)"]))
        updated, changed = rb.prune_baseline(baseline, measured)
        self.assertEqual((updated["code_bytes"], changed), ({"pkg/": 100, "pkg/a.rs": 60}, 1))

    def test_load_git_renames_against_real_repo_cases(self):
        def git(repo: Path, *args: str) -> None:
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init")
            git(repo, "config", "user.email", "test@example.invalid")
            git(repo, "config", "user.name", "Test")
            (repo / "a.rs").write_text("fn alpha() { let v = 1; let w = 2; }\n", encoding="utf-8")
            (repo / "b.rs").write_text("fn beta() { let x = 1; let y = 2; }\n", encoding="utf-8")
            (repo / "c.rs").write_text("fn gamma() { let p = 1; let q = 2; }\n", encoding="utf-8")
            (repo / "d.rs").write_text("fn delta() { let m = 1; let n = 2; }\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            # 1. Staged git mv -> detected
            git(repo, "mv", "a.rs", "a_moved.rs")
            # 2. Unstaged move to untracked file -> NOT detected (fail-closed)
            (repo / "b.rs").rename(repo / "b_untracked.rs")
            # 3. Heavily rewritten move -> NOT paired (fail-closed)
            git(repo, "mv", "c.rs", "c_rewritten.rs")
            (repo / "c_rewritten.rs").write_text(
                "\n".join(f"fn unrelated_{i}() -> i32 {{ {i} }}" for i in range(40)) + "\n",
                encoding="utf-8",
            )
            git(repo, "add", "c_rewritten.rs")
            # 4. Plain deletion -> NOT detected (fail-closed)
            git(repo, "rm", "d.rs")

            renames, err = rb.load_git_renames_against("HEAD", repo_root=repo)
            self.assertIsNone(err)
            self.assertEqual(renames, {"a.rs": "a_moved.rs"})

            # 5. Invalid ref surfaces git stderr instead of swallowing as empty map
            bad_renames, bad_err = rb.load_git_renames_against("nonexistent-ref-xyz", repo_root=repo)
            self.assertEqual(bad_renames, {})
            self.assertIsNotNone(bad_err)
            self.assertIn("failed", bad_err)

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

    def test_corpus_floor_only_increases(self):
        key = "fp_report_min_inputs"
        base = {"floors": {key: 12}}
        for actual in (11, 12, 13):
            measured = {f"floor:{key}": actual}
            errors, prunable = rb.evaluate(base, measured)
            self.assertEqual(bool(errors), actual < 12)
            self.assertEqual(bool(prunable), actual > 12)
            updated, _ = rb.prune_baseline(base, measured)
            self.assertEqual(updated["floors"][key], max(12, actual))
            self.assertEqual(bool(rb.check_monotonic_against(base, {"floors": {key: actual}})), actual < 12)
        self.assertTrue(rb.check_monotonic_against(base, {}))

    def test_check_monotonic_allows_superseded_facade_only_with_zero_invariant(self):
        bp = "java-agent/shared/src/main/java/io/ohmyrasp/agent/backport/BackportHooks.java"
        base = {"code_bytes": {bp: 19621, "other.java": 500}, "invariants": {}}
        ok = {
            "code_bytes": {"other.java": 500},
            "invariants": {"backport_hooks_facade_violations": 0},
        }
        self.assertEqual(rb.check_monotonic_against(base, ok), [])
        missing_inv = {"code_bytes": {"other.java": 500}, "invariants": {}}
        self.assertEqual(len(rb.check_monotonic_against(base, missing_inv)), 1)
        relaxed_inv = {
            "code_bytes": {"other.java": 500},
            "invariants": {"backport_hooks_facade_violations": 1},
        }
        self.assertEqual(len(rb.check_monotonic_against(base, relaxed_inv)), 1)
        dropped_other = {
            "code_bytes": {},
            "invariants": {"backport_hooks_facade_violations": 0},
        }
        self.assertEqual(len(rb.check_monotonic_against(base, dropped_other)), 1)

    def test_live_repo_ratchets_are_green(self):
        import json
        baseline = json.loads(rb.RATCHETS_FILE.read_text(encoding="utf-8"))
        measured = rb.collect_metrics(rb.ROOT, baseline)
        failures, _ = rb.evaluate(baseline, measured)
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
