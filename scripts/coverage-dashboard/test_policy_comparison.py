"""Retained decision comparisons are evidence about policy, never a runtime receipt."""

import hashlib
import itertools
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from coverage_data import DashboardData, script_id
from policy_comparison import read
from server import ROOT


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PolicyComparisonTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.archive = Path(temp.name)
        jar = b"ordinary candidate"
        self.sha = hashlib.sha256(jar).hexdigest()
        folder = self.archive / "candidates" / ("sha256-" + self.sha)
        folder.mkdir(parents=True)
        self.jar = folder / "ohmyrasp-agent-all.jar"
        self.jar.write_bytes(jar)
        build = save(
            folder / "build.json",
            {"package_sha256": {self.jar.name: self.sha}, "git_commit": "a" * 40},
        )
        self.path = folder / "checks/retained-policy-comparison/comparison.json"
        obs = {
            "rule": "archive_traversal",
            "basis": None,
            "archived_action": "block",
            "count": 3,
            "shared": True,
            "source": "PRIVATE-SOURCE",
        }
        self.script = "activemq/java11.sh"
        second = "activemq/java17.sh"
        self.ids = {script_id(s) for s in [self.script, second]}
        self.data = {
            "candidate_sha256": self.sha,
            "archived_jar_sha256": "d" * 64,
            "commit": "a" * 40,
            "build_manifest_sha256": build,
            "archived_jar": "PRIVATE-PATH",
            "decision_columns": ["known_rule", "canonical_id", "outcome"],
            "cohort": {
                self.script: {
                    "observations": [obs, obs],
                    "original_runner_status": "passed",
                },
                second: {"observations": [], "original_runner_status": "failed"},
            },
            "policy_comparisons": [
                dict(
                    rule="archive_traversal",
                    basis=None,
                    engine=e,
                    request=r,
                    host_outside_blocks=h,
                    archived=[True, "archive_traversal", "BLOCK"],
                    candidate=[True, "archive_traversal", "BLOCK"],
                )
                for e, r, h in itertools.product(
                    ["primary", "backport"], [False, True], [False, True]
                )
            ],
            "counts": dict(
                cohort_cases=2,
                cases_with_stored_rule_actions=1,
                observed_rule_basis_pairs=1,
                projected_comparisons=8,
                changed_comparisons=0,
                unknown_rule_pairs_in_candidate=0,
            ),
        }
        save(self.path, self.data)

    def test_comparisons_stay_separate_from_actual_receipts(self):
        source = DashboardData(ROOT, self.archive, [], None)
        versions, inputs = source.inputs()
        a = source.build(inputs)
        self.assertIn(self.sha, a["builds"])
        entry = a["policyComparisons"][self.sha]
        self.assertEqual(
            (entry["total"], entry["observed"], entry["comparisons"], entry["changed"]),
            (2, 1, 8, 0),
        )
        case = script_id(self.script)
        self.assertEqual(
            entry["cases"][case],
            {
                "comparisons": 8,
                "pairs": 1,
                "changed": 0,
                "shared": True,
                "rules": ["archive_traversal"],
            },
        )
        self.assertEqual(
            entry["rules"]["archive_traversal"],
            {"pairs": 1, "comparisons": 8, "changed": 0},
        )
        self.assertNotIn(self.sha, a["cases"][case]["receipts"])
        self.assertFalse(a["cases"][case]["observations"])
        self.assertNotIn("PRIVATE-", json.dumps(a))
        self.data["policy_comparisons"][0]["candidate"] = [
            False,
            "archive_traversal",
            "LOG",
        ]
        self.data["counts"].update(
            changed_comparisons=1, unknown_rule_pairs_in_candidate=1
        )
        save(self.path, self.data)
        after, inputs = source.inputs()
        self.assertNotEqual(versions, after)
        b = source.build(inputs)
        self.assertEqual(b["policyComparisons"][self.sha]["cases"][case]["changed"], 1)
        self.assertNotIn(self.sha, b["cases"][case]["receipts"])
        reports = self.archive / "summaries"
        save(
            reports / "ordinary/summary.json",
            {
                "meta": {"run_id": "20261211T125015Z", "agent_sha256": self.sha},
                "results": [{"script": self.script, "status": "failed"}],
            },
        )
        source.report_dirs = [reports]
        c = source.build(source.inputs()[1])
        self.assertEqual(c["cases"][case]["receipts"][self.sha]["last"], ["failed"])
        self.assertEqual(c["policyComparisons"], b["policyComparisons"])
        self.jar.write_bytes(b"another candidate")
        versions, inputs = source.inputs()
        self.assertNotEqual(versions, after)
        wrong = source.build(inputs)
        self.assertFalse(wrong["policyComparisons"])
        self.assertEqual(wrong["cases"][case]["receipts"][self.sha]["last"], ["failed"])
        self.assertTrue(any("策略检查结果" in n for n in wrong["warnings"]))

    def test_recovery_is_bound_to_original_report_and_exact_added_observations(self):
        self.data["shard_sha256"] = ["7" * 64]
        previous = save(self.path, self.data)
        self.path.with_name("original-" + previous + ".json").write_bytes(self.path.read_bytes())
        name = "activemq/java17.sh"
        added = self.data["cohort"][self.script]["observations"][:1]
        self.data["cohort"][name]["observations"] = added
        self.data["counts"]["cases_with_stored_rule_actions"] += 1
        cases = {n: {"fingerprint": "3" * 24, "script_sha256": "4" * 64, "shard_sha256": "7" * 64}
                 for n in self.data["cohort"]}
        encoded = (json.dumps(added, sort_keys=True, indent=2) + "\n").encode()
        cases[name]["observations_sha256"] = hashlib.sha256(encoded).hexdigest()
        receipt = {"original_report_sha256": previous, "cases": cases, "recovered_cases": [name], "missing_cases": [],
                   "historical_jar_sha256": self.data["archived_jar_sha256"], "candidate_sha256": self.sha}
        raw = json.dumps(receipt).encode()
        digest = hashlib.sha256(raw).hexdigest()
        path = self.path.parent.parent / "advisory-observations" / (digest + ".json")
        path.parent.mkdir()
        path.write_bytes(raw)
        self.data.update(original_report_sha256=previous, recovery_sha256=digest)
        save(self.path, self.data)
        self.assertEqual(2, read(self.path, script_id, self.ids, {})[1]["fingerprintedCases"])
        self.data["cohort"][name]["observations"] = [{**added[0], "archived_action": "log"}]
        save(self.path, self.data)
        with self.assertRaises(ValueError):
            read(self.path, script_id, self.ids, {})

    def test_incomplete_duplicate_or_misbound_comparisons_are_rejected(self):
        rows = self.data["policy_comparisons"]
        for replacement in (rows[:-1], [rows[0], *rows[:-1]]):
            save(self.path, {**self.data, "policy_comparisons": replacement})
            with self.assertRaises(ValueError):
                read(self.path, script_id, self.ids, {})
        for bad in (
            {"candidate_sha256": "e" * 64},
            {"build_manifest_sha256": "b" * 64},
            {"counts": {**self.data["counts"], "changed_comparisons": 1}},
        ):
            save(self.path, {**self.data, **bad})
            with self.assertRaises(ValueError):
                read(self.path, script_id, self.ids, {})
