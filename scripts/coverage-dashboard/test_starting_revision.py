import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from starting_revision import attach_to_pack, historical_rows, hosted_cohort


class StartingRevisionTests(unittest.TestCase):
    def test_repeated_summary_and_another_versions_status_are_not_added_to_the_baseline(self):
        case = {"fingerprints": {"base": "original", "candidate": "changed"}, "matches": {"base": [], "candidate": []}}
        with tempfile.TemporaryDirectory() as work:
            a, b = (Path(work) / n for n in ("first.json", "copy.json"))
            raw = json.dumps({"meta": {"run_id": "one"}, "results": [
                {"script": "vulhub/example/test.sh", "status": "failed", "fingerprint": "original"},
                {"script": "example/test.sh", "status": "passed", "fingerprint": "unrelated"}]})
            a.write_text(raw)
            b.write_text(raw)
            total, sources = historical_rows([a, b], {"example/test.sh": case})
        self.assertEqual(1, total)
        self.assertEqual(1, len(sources))
        self.assertEqual(["failed"], [r["status"] for r in case["matches"]["base"]])
        self.assertEqual([], case["matches"]["candidate"])


    def test_hosted_baseline_requires_unique_shards_and_the_entire_fingerprinted_roster(self):
        commit = "a" * 40
        cases = {n: {"fingerprints": {"starting_revision": n}} for n in ("alpha", "beta")}
        with tempfile.TemporaryDirectory() as work:
            def save(i, name):
                p = Path(work) / str(i)
                p.write_text(json.dumps({"meta": {"shard": f"{i}/2", "git_head": commit[:12]},
                                         "results": [{"script": name, "fingerprint": name, "status": "passed"}]}))
                return p
            a, b = save(1, "alpha"), save(2, "beta")
            self.assertEqual({"passed": 2}, hosted_cohort([a, b], cases, commit)["statuses"])
            with self.assertRaises(ValueError):
                hosted_cohort([a], cases, commit)
            with self.assertRaises(ValueError):
                hosted_cohort([a, a], cases, commit)
            with self.assertRaises(ValueError):
                hosted_cohort([a, save(2, "alpha")], cases, commit)
            cases["beta"]["fingerprints"]["starting_revision"] = "another-jar-set"
            with self.assertRaises(ValueError):
                hosted_cohort([a, save(2, "beta")], cases, commit)

    def test_attached_baseline_cannot_replace_the_handoff_or_claim_current_behavior(self):
        name = "example/check.sh"
        universal = "f" * 64
        row = {"status": "passed", "historical_runner": {"fingerprint": "handoff"}, "observations": []}
        pack = {"schema": 1, "reference_sha256": universal, "advisory_report_sha256": "source",
                "cases": {"advisory/" + name: row}, "expected": {}}
        result = {"hosted_cohort": {"single_attempt": True, "cases": 1, "run": 7},
                  "reference_revision": "a" * 40, "advisory_report_sha256": "source",
                  "packages": {"candidate": {"ohmyrasp-agent-all.jar": universal}},
                  "starting_revision_to_handoff": {"failed -> passed": 1},
                  "cases": {name: {"fingerprints": {"starting_revision": "base", "handoff": "handoff"},
                                   "original_runner_status": "passed",
                                   "matches": {"starting_revision": [{"summary_sha256": "z", "status": "failed"}]}}}}
        with tempfile.TemporaryDirectory() as tmp:
            raw = json.dumps(pack).encode()
            path = Path(tmp) / (hashlib.sha256(raw).hexdigest() + ".json")
            path.write_bytes(raw)
            attached = attach_to_pack(path, result)
            new = json.loads(attached.read_bytes())["cases"]["advisory/" + name]
            self.assertEqual("failed", new["historical_runner"]["starting_revision"]["status"])
            self.assertEqual("passed", new["status"])
            self.assertNotIn("behavior", new)
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(attach_to_pack(attached, result), attached)
            result["advisory_report_sha256"] = "other"
            with self.assertRaises(ValueError):
                attach_to_pack(path, result)
