"""Unit tests for scripts/rasp-loop.py scorecard regression comparison."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("rasp_loop", Path(__file__).resolve().parent / "rasp-loop.py")
rasp_loop = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(rasp_loop)
quality = rasp_loop.decision_quality


def decisions():
    return {name: quality.summarize(name, 4, "a" * 64, [1, 2], [3])
            for name in quality.GROUPS}


class RaspLoopTest(unittest.TestCase):
    def test_report_keeps_blocks_records_and_mixed_labels_apart(self):
        groups = decisions()
        self.assertEqual(groups["searches"]["false_positive_rate"], 0.5)
        self.assertEqual(groups["searches"]["signal_rate"], 0.75)
        self.assertEqual(groups["positive_recordings"]["not_blocked_rate"], 0.5)
        self.assertEqual(groups["positive_recordings"]["false_negative_rate"], 0.25)
        for name in quality.MIXED:
            self.assertNotIn("false_positive_rate", groups[name])
        lines = ["Gradle started"] + [
            "\t".join(("DECISIONS-v1", key, "4", row["population"], json.dumps(row["blocked_ids"]),
                       json.dumps(row["recorded_ids"]))) for key, row in groups.items()]
        self.assertEqual(quality.parse("\n".join(lines)), groups)
        for incomplete in (lines[1:-1], lines + lines[-1:], ["DECISIONS-v1\tshort"]):
            with self.assertRaises(ValueError):
                quality.parse("\n".join(incomplete))

    def test_a_better_total_cannot_pay_for_a_new_false_block(self):
        previous = {"decisions": decisions()}
        current = {"ok": True, "decisions": decisions()}
        current["decisions"]["searches"] = quality.summarize("searches", 4, "a" * 64, [4], [3])
        delta = {r["metric"]: r for r in rasp_loop.apply_comparison(current, previous)}["searches.block"]
        self.assertEqual(delta["delta"], -1)
        self.assertEqual(delta["new_errors"], [4])
        self.assertEqual(delta["status"], "REGRESSED")
        self.assertFalse(current["ok"])

    def test_an_unrelated_block_in_the_same_recording_does_not_hide_a_lost_decision(self):
        previous = {"decisions": decisions()}
        current = {"ok": True, "decisions": decisions()}
        group = "reference_blocks"
        current["decisions"][group] = quality.summarize(group, 4, "a" * 64, [1], [2, 3])
        changes = {r["metric"]: r for r in rasp_loop.apply_comparison(current, previous)}
        self.assertEqual(changes["positive_recordings.block"]["status"], "HELD")
        self.assertEqual(changes[group + ".block"]["status"], "REGRESSED")
        self.assertEqual(changes[group + ".signal"]["status"], "HELD")
        self.assertFalse(current["ok"])

    def test_losing_a_signal_counts_even_if_the_total_is_unchanged(self):
        previous = {"decisions": decisions()}
        current = {"ok": True, "decisions": decisions()}
        for group in ("submitted_writes", "submitted_reads", "other_searches"):
            current["decisions"][group] = quality.summarize(group, 4, "a" * 64, [1, 2], [4])
        changes = {r["metric"]: r for r in rasp_loop.apply_comparison(current, previous)}
        self.assertFalse(current["ok"])
        for group in ("submitted_writes", "submitted_reads", "other_searches"):
            self.assertEqual(changes[group + ".block"]["status"], "HELD")
            signal = changes[group + ".signal"]
            self.assertEqual(signal["status"], "REGRESSED")
            self.assertEqual(signal["delta"], 0)
            self.assertEqual(signal["new_errors"], [4 if group == "other_searches" else 3])
        self.assertNotIn("false_negative_rate", current["decisions"]["submitted_reads"])
        self.assertNotIn("false_positive_rate", current["decisions"]["other_searches"])

    def test_different_inputs_and_broken_counts_are_incomparable(self):
        base = {"decisions": decisions()}
        for change in (dict(population="e" * 64), dict(total=0), dict(blocks=0),
                       dict(blocked_ids=[3]), dict(blocked_ids=[0, 1]), dict(recorded_ids=[5]),
                       dict(recorded_ids=[True]), dict(recorded_ids=["bad"])):
            current = copy.deepcopy(base)
            current["ok"] = True
            current["decisions"]["searches"].update(change)
            rasp_loop.apply_comparison(current, base)
            self.assertFalse(current["ok"])
            self.assertIn("comparison_error", current)
        current = {"ok": True}
        rasp_loop.apply_comparison(current, base)
        self.assertFalse(current["ok"])

    def test_no_output_from_a_successful_build_is_not_a_measurement(self):
        with patch.object(rasp_loop, "run_cmd", return_value=(0, "no data", 1)), \
                patch.object(rasp_loop.rb, "collect_metrics", return_value={}), \
                patch.object(rasp_loop.rb, "evaluate", return_value=([], [])):
            card = rasp_loop.run_scorecard("quick", "cache", None, accuracy=True)
            self.assertFalse(card["ok"])
            self.assertIsNone(card["decisions"])
            self.assertIn("missing groups", card["steps"][-1]["reason"])

    def test_measurements_can_run_beside_other_gradle_builds(self):
        with patch.object(rasp_loop, "run_cmd", return_value=(1, "build failed", 1)) as run, \
                patch.object(rasp_loop, "git_head", return_value="test"), \
                patch.object(rasp_loop.rb, "collect_metrics", return_value={}), \
                patch.object(rasp_loop.rb, "evaluate", return_value=([], [])):
            for configured, expected in [("", "/cache/scorecard-gradle"), ("/chosen", "/chosen")]:
                with patch.dict(os.environ, {"OHMYRASP_GRADLE_HOME": configured}):
                    card = rasp_loop.run_scorecard("quick", "/cache", None, accuracy=True)
                self.assertFalse(card["ok"])
                self.assertEqual(run.call_args.kwargs["env"]["OHMYRASP_GRADLE_HOME"], expected)
                self.assertIn("exit", card["steps"][-1]["reason"])

    def test_even_without_a_comparison_wrong_decisions_fail_the_scorecard(self):
        groups = decisions()
        for group in ("submitted_writes", "reference_blocks"):
            groups[group] = quality.summarize(group, 1, "a" * 64, [1], [])
        groups["ordinary_controls"] = quality.summarize("ordinary_controls", 1, "a" * 64, [], [1])
        self.assertEqual(quality.failures(groups, 4), [])
        self.assertEqual(len(quality.failures(groups, 3)), 1)
        for group in ("submitted_writes", "reference_blocks", "ordinary_controls"):
            broken = groups.copy()
            if group == "ordinary_controls":
                broken[group] = quality.summarize(group, 1, "a" * 64, [1], [])
            else:
                broken[group] = quality.summarize(group, 1, "a" * 64, [], [1])
            self.assertIn(group, quality.failures(broken, 4)[0])
        with patch.object(rasp_loop, "run_cmd", return_value=(0, "", 1)), \
                patch.object(rasp_loop.rb, "collect_metrics", return_value={}), \
                patch.object(rasp_loop.rb, "evaluate", return_value=([], [])), \
                patch.object(quality, "parse", return_value=broken):
            card = rasp_loop.run_scorecard("quick", "cache", None, accuracy=True)
            self.assertFalse(card["ok"])
            self.assertIn("ordinary_controls", card["steps"][-1]["reason"])
            self.assertEqual(card["decisions"], broken)

    def test_compare_scorecards_flags_regression_and_improvement(self):
        prev = {
            "metrics": {
                "registry_unmapped_rules": 0,
                "hook_registry_instanceof": 2,
                "strict_go_code_bytes": 1775,
            }
        }
        curr = {
            "ok": True,
            "metrics": {
                "registry_unmapped_rules": 1,
                "hook_registry_instanceof": 1,
                "strict_go_code_bytes": 1775,
            },
        }
        deltas = rasp_loop.apply_comparison(curr, prev)
        by_metric = {d["metric"]: d["status"] for d in deltas}
        self.assertEqual(by_metric["registry_unmapped_rules"], "REGRESSED")
        self.assertEqual(by_metric["hook_registry_instanceof"], "IMPROVED")
        self.assertEqual(by_metric["strict_go_code_bytes"], "HELD")
        # Overall verdict must flip to False so text, JSON, and exit code agree.
        self.assertFalse(curr["ok"])
        self.assertTrue(curr["comparison_regressed"])


if __name__ == "__main__":
    unittest.main()
