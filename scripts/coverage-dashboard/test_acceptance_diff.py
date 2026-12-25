import copy
import unittest

import acceptance_diff as diff


def report():
    layer = {"comparisons": 1, "differences": 0, "rules": [], "sources": {}, "status": "equal"}
    item = dict(layers=dict(policy=layer, detector=layer,
                            hook=dict(layer, status="changed", differences=1)),
                servlet_controls={"reads": 2})
    return dict(layers_schema=1, selection="all", cases={"app/one": item}, candidate_sha256="a"*64,
                reference_sha256="b"*64, reader_sha256="c"*64, pack_sha256="d"*64)


class ComparisonTest(unittest.TestCase):
    def test_different_regression_on_same_case_is_not_an_unchanged_failure(self):
        before = report()
        after = copy.deepcopy(before)
        after["candidate_sha256"] = "e" * 64
        self.assertEqual({"persistent"}, set(diff.compare(before, after)["transitions"]))
        after["cases"]["app/one"]["servlet_controls"]["reads"] = 3
        self.assertEqual({"different_failure"}, set(diff.compare(before, after)["transitions"]))

    def test_missing_input_is_never_a_fix(self):
        before = report()
        after = report()
        hook = after["cases"]["app/one"]["layers"]["hook"]
        hook.update(status="unknown-rule", differences=0)
        self.assertEqual({"inconclusive"}, set(diff.compare(before, after)["transitions"]))
        hook["status"] = "equal"
        self.assertEqual({"fixed"}, set(diff.compare(before, after)["transitions"]))
        self.assertEqual({"new_failure"}, set(diff.compare(after, before)["transitions"]))
        hook["comparisons"] = 0
        with self.assertRaises(ValueError):
            diff.compare(before, after)

    def test_temporal_comparisons_require_identical_inputs(self):
        for field in ("reader_sha256", "pack_sha256", "reference_sha256", "selection", "layers_schema"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                diff.compare(report(), {**report(), field: "e"*64})
