import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from vulhub_evidence import build_report


class EvidenceTest(unittest.TestCase):
    def test_catalog_relations_and_logs_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            run = logs / "vulhub-example-protected"
            run.mkdir(parents=True)
            (root / "environments.toml").write_text(
                '[[environment]]\npath="app/one"\ncve=["CVE-2000-0001"]\n'
                '[[environment]]\npath="app/two"\ncve=["CVE-2000-0001"]\n')
            scripts = root / "acceptance"
            (scripts / "vulhub" / "app").mkdir(parents=True)
            name = "vulhub/app/example-java8.sh"
            (scripts / name).write_text('# path app/one\nprotected_dir="logs/vulhub-example-protected"\n')
            (run / "events.jsonl").write_text(
                '{"hook":"example","algorithm":"test","action":"block","details":{"path":"PRIVATE-VALUE"}}\n'
                '{"hook":"http","algorithm":"latency","action":"observe","kind":"telemetry"}\ninvalid\n')
            inventory = build_report(root, {"app"}, [(7, f"CVE-2000-0001 `acceptance/{name}`")], scripts, logs)
            a, b = inventory["environments"]
            self.assertEqual(a["exact_path_script_references"], [name])
            self.assertEqual(b["exact_path_script_references"], [])
            self.assertEqual(a["ledger_rows_sharing_identifier"], b["ledger_rows_sharing_identifier"])
            summary, = inventory["historical_logs"].values()
            self.assertEqual(summary["invalid_records"], 1)
            self.assertEqual(len(summary["decisions"]), 1)
            self.assertNotIn("PRIVATE-VALUE", json.dumps(inventory))
