import json
import tempfile
import unittest
from pathlib import Path

from starting_revision import historical_rows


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
