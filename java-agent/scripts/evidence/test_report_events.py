import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance" / "corpus"))
from report_events import inspect


class ReportEventTest(unittest.TestCase):
    def capture(self, run, raw, echoed):
        phase = run / "sample" / "block"
        phase.mkdir(parents=True)
        jar = run / "agent.jar"
        jar.write_bytes(b"fixture")
        def digest(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        (phase / "summary.json").write_text(json.dumps({"app": "sample", "arm": "block", "identity": {"sha256": digest(jar)}}))
        (phase / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in raw))
        with zipfile.ZipFile(phase / "junit.zip", "w") as archive:
            for i, (arm, scope, records) in enumerate(echoed):
                suite = ET.Element("testsuite", name="billing.Invoice", hostname="corpus-" + arm)
                case = ET.SubElement(suite, "testcase", classname="billing.Invoice", name="private-test-display")
                output = ET.SubElement(case if scope == "testcase" else suite, "system-err")
                output.text = "\n".join("[OHMYRASP] " + json.dumps(record, sort_keys=True) for record in records)
                archive.writestr(f"reports/report-{i}.xml", ET.tostring(suite))
        files = {n: digest(phase / n) for n in ("events.jsonl", "summary.json", "junit.zip")}
        (phase / "files.json").write_text(json.dumps(files))
        (run / "run.json").write_text(json.dumps({"selected_apps": ["sample"], "selected_arms": ["block"],
            "agent_sha256": digest(jar), "phases": {"sample/block": {"files_sha256": digest(phase / "files.json"),
            "junit_xml": len(echoed)}}}))

    @staticmethod
    def event(time):
        return {"action": "log", "details": {"operand": "private-event-value"}, "kind": "detection",
                "algorithm": "invoice", "timestamp": time}

    def test_exact_matches_keep_output_scope_and_exclude_other_arms(self):
        one, two, none = map(self.event, range(3))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lookalike = {**none, "details": {"operand": "different"}}
            self.capture(root, [one, two, none], [("block", "testsuite", [one, one, lookalike]),
                                                  ("block", "testcase", [two]), ("baseline", "testcase", [none])])
            report = inspect(root, "sample", "block")
            self.assertEqual(report["foreign_reports"], 1)
            a, b, c = report["rows"]
            self.assertEqual((a["locations"][0]["scope"], a["locations"][0]["echoes"]), ("testsuite", 2))
            self.assertEqual(b["locations"][0]["scope"], "testcase")
            self.assertEqual(c["status"], "no-output-match")
            self.assertNotIn("private-", json.dumps(report))
            (root / "sample/block/events.jsonl").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                inspect(root, "sample", "block")

    def test_duplicates_are_ambiguous_on_either_side(self):
        one, two = self.event(1), self.event(2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.capture(root, [one, one, two], [("block", "testsuite", [one, two]), ("block", "testcase", [two])])
            report = inspect(root, "sample", "block", "invoice")
            self.assertEqual(report["counts"], {"ambiguous": 3})
            self.assertEqual(len(report["rows"][-1]["locations"]), 2)

    def test_non_record_stream_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.capture(root, [[]], [])
            with self.assertRaisesRegex(ValueError, "Malformed agent event on line 1"):
                inspect(root, "sample", "block")
