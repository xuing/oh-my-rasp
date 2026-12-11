import json
import tempfile
import unittest
from pathlib import Path

from starting_revision import historical_rows, hosted_cohort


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
