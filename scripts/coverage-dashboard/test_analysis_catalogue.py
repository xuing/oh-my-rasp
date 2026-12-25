"""Scope and evidence checks for the user-facing cause and rule descriptions."""
from contextlib import closing
import json
from pathlib import Path
import unittest

import analysis_catalogue
import coverage_data
import layer_view
import progress_store

ROOT = Path(__file__).resolve().parents[2]


def unique_keys(pairs):
    output = dict(pairs)
    if len(output) != len(pairs):
        raise ValueError("Duplicate explanation")
    return output


class ExplanationsTest(unittest.TestCase):
    def test_current_sources_and_explanations_are_in_sync(self):
        rules, aliases = coverage_data.registry(ROOT)
        _, groups, scripts = coverage_data.scenario_catalogue(ROOT, aliases)
        reviewed = json.loads(analysis_catalogue.ADVISORIES.read_bytes(), object_pairs_hook=unique_keys)
        methods = json.loads(analysis_catalogue.CHECKS.read_bytes(), object_pairs_hook=unique_keys)
        self.assertEqual(set(scripts), set(reviewed))
        self.assertEqual(methods, analysis_catalogue.checks(rules))
        for name, script in scripts.items():
            with self.subTest(name=name):
                group = groups[coverage_data.script_id(name)]
                self.assertTrue(group["explanation"])
                self.assertFalse(set(script["rules"]) - methods.keys())
                bulletin = group["explanation"].get("bulletin")
                if bulletin:
                    self.assertTrue(name.startswith("struts2/" + bulletin.lower().replace("-", "") + "-"))

    def test_changed_identifiers_cannot_borrow_explanations(self):
        reviewed = dict(title="Check", cause="Type confusion", fix="Validate", references=["CVE-2001-1001"])
        self.assertIsNotNone(analysis_catalogue.cause(reviewed, reviewed["references"]))
        self.assertIsNone(analysis_catalogue.cause(reviewed, []))
        self.assertIsNone(analysis_catalogue.cause(reviewed, ["CVE-2001-2002"]))
        with self.assertRaises(ValueError):
            analysis_catalogue.cause(dict(reviewed, bulletin="../unsafe"), reviewed["references"])

    def test_one_cve_selects_all_related_paths_once(self):
        cases = analysis_catalogue.resolve_cases(["CVE-2017-5638", "S2-046", "app-cxf"], ROOT)
        self.assertEqual(["advisory/struts2/s2045-java8.sh", "advisory/struts2/s2046-java8.sh", "app/cxf"],
                         cases)
        sid = coverage_data.script_id("activemq/46604-java11.sh")
        self.assertEqual(["advisory/activemq/46604-java11.sh"],
                         analysis_catalogue.resolve_cases(["advisory-" + sid], ROOT))
        with self.assertRaisesRegex(ValueError, "No registered"):
            analysis_catalogue.resolve_cases(["CVE-1900-1234"], ROOT)

    def test_two_operations_can_share_one_cve_and_combined_tests_do_not_establish_individual_coverage(self):
        build = "1" * 64
        one, two = "CVE-2000-1212", "CVE-2000-3434"
        observed = dict(last=["passed"], latest="20261212T080000Z", verifiedRules=["demo"], verifiedAction="block")
        def test_case(targets):
            return dict(product="Example", targets=targets, receipts={build: observed})

        data = dict(updated="2026-12-12T10:00:00Z", default=build, cases={
            "a": test_case([one]), "b": test_case([one]), "c": test_case([one, two])})
        with closing(progress_store.build_database(data)) as db:
            counts = progress_store.project(db)["totals"]["vulnerabilities"]
            self.assertEqual((3, 2, 1, 0), tuple(counts[k] for k in ("total","cves","detected_cves","blocked_cves")))
            self.assertEqual([2, 0], [r[0] for r in db.execute("SELECT measured FROM cve_coverage ORDER BY cve")])
            self.assertEqual([], db.execute("PRAGMA foreign_key_check").fetchall())

    def test_script_only_rules_stay_distinct_from_observed_actions(self):
        data = dict(updated="2026-12-12T10:00:00Z", default="a" * 64, cases={"example": dict(product="demo")},
                    groups={"example": dict(rules=["mentioned", "also_mentioned"],
                                            explanation=dict(title="Example", cause="Cause", fix="Fix"))})
        with closing(progress_store.build_database(data)) as db:
            view = progress_store.project(db)
            case = view["scenarios"]["advisory-example"]
            self.assertEqual("Cause", case["explanation"]["cause"])
            self.assertEqual(["script","script"], [r["source"] for r in case["rules"]])
            self.assertFalse(any(r["occurrences"] for r in case["rules"]))
            self.assertFalse(case["has_full"])
            self.assertFalse(case.get("actions"))

    def test_policy_actions_require_matching_inputs_and_all_conditions(self):
        key = "example|event"
        seed = {"observations": [key]}
        policy = dict(status="equal", comparisons=4, differences=0, rules=["example"])
        row = {"layers": {"policy": policy}}
        # Packs from December 2026 also hold the decisions 0 to 3 of an agent that no longer exists.
        expected = {key: {str(i): [True, "example", "BLOCK" if i & 2 else "LOG"] for i in range(8)}}
        actual = layer_view.policy_actions(seed, expected, row, {})
        self.assertEqual({"example": {"request": {"BLOCK": 2}, "background": {"LOG": 2}}}, actual)
        with self.assertRaises(ValueError):
            layer_view.policy_actions(seed, expected, row, {key: {"4": {}}})
        del expected[key]["7"]
        with self.assertRaises(ValueError):
            layer_view.policy_actions(seed, expected, row, {})
        policy["status"] = "changed"
        self.assertFalse(layer_view.policy_actions(seed, expected, row, {}))
