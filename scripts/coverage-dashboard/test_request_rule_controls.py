"""A packaged unit assertion cannot fill a historical runner gap."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import acceptance_diff
import acceptance_layers
import request_rule_controls as controls


def boundaries():
    return {"cases": {name: dict(status="passed", observations=[], historical_runner=dict(
        jar_sha256="1" * 64, fingerprint="2" * 24, setup_output_verified=True)) for name in controls.CONTROLS}}


class RequestRuleTest(unittest.TestCase):
    def setUp(self):
        self.pack = boundaries()
        self.pack["request_controls"] = controls.profile(self.pack)
        self.methods = controls.selection(self.pack["cases"])
        self.rows = [method + "\tSUCCESSFUL" for method in self.methods]

    def evaluate(self, failed=None):
        lines = [key + ("\tFAILED" if key == failed else "\tSUCCESSFUL") for key in self.methods]
        status = controls.summarize(self.methods, lines)
        data = {name: dict(comparisons=0, changed_pairs=[], rules=[], policy="no-input", replay_status="no-input",
                          request_rule_controls=proof) for name, proof in status.items()}
        acceptance_layers.combine(data, {}, {}, {})
        return data

    def test_every_family_has_both_sides_without_changing_the_runner_verdict(self):
        results = self.evaluate()
        for row in results.values():
            for counts in row["request_rule_controls"]["rules"].values():
                self.assertTrue(counts["positive"] and counts["benign"])
            self.assertEqual("equal", row["layers"]["detector"]["status"])
            self.assertEqual("no-input", row["replay_status"])
        self.assertEqual(0, acceptance_layers.gate(results, "rule-controls"))
        self.assertEqual(2, acceptance_layers.gate(results, "detector"))
        self.assertEqual(2, acceptance_layers.gate({**results, "app/example": {"replay_status": "equal"}}, "rule-controls"))

    def test_failed_positive_or_negative_is_never_a_no_input_pass(self):
        failures = []
        for role in ("positive", "benign"):
            method = next(k for k, (name, _, side) in self.methods.items() if name == controls.JIRA and role == side)
            results = self.evaluate(method)
            for gate in ("replay", "behavior", "rule-controls", "detector", "hook"):
                self.assertEqual(1, acceptance_layers.gate(results, gate))
            row = results[controls.JIRA]
            self.assertEqual("changed", row["replay_status"])
            self.assertEqual(1, row["layers"]["detector"]["differences"])
            failures.append(acceptance_diff.signature({}, row, "detector"))
        self.assertNotEqual(*failures)

    def test_missing_duplicate_unknown_or_skipped_result_cannot_pass(self):
        for lines in (self.rows[:-1], self.rows + [self.rows[0]], self.rows + ["wrong\tSUCCESSFUL"],
                      [self.rows[0].replace("SUCCESSFUL", "ABORTED"), *self.rows[1:]]):
            with self.assertRaises(ValueError):
                controls.summarize(self.methods, lines)

    def test_rule_filter_is_exact_and_inputs_must_be_frozen(self):
        rule = "request_expression_path"
        self.pack["expected"] = {}
        self.assertEqual({controls.CONFLUENCE}, acceptance_layers.for_rule(self.pack, rule))
        with patch.object(controls, "run", side_effect=lambda _j, _p, _s, sel: [k + "\tSUCCESSFUL" for k in sel]):
            result = controls.replay(None, None, None, self.pack, self.pack["cases"], rule)
        self.assertEqual({rule}, set(result[controls.CONFLUENCE]["rules"]))
        self.assertEqual({}, controls.replay(None, None, None, self.pack, [controls.JIRA], rule))
        changed = deepcopy(self.pack)
        changed["request_controls"]["sources"] = {}
        with self.assertRaisesRegex(ValueError, "sources"):
            controls.replay(None, None, None, changed, self.pack["cases"], rule)
        self.pack["cases"][controls.JIRA]["historical_runner"]["setup_output_verified"] = False
        with self.assertRaisesRegex(ValueError, "boundary"):
            controls.profile(self.pack)
