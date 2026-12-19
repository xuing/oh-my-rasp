"""Only report corroborated output discrepancies. Never promote application text to an agent finding."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree as ET
import zipfile

from coverage_data import corpus_module, stamp
import output_review
from server import ROOT


class OutputReviewTest(unittest.TestCase):
    def setUp(self):
        corpus_module(ROOT)
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run = Path(temp.name).resolve()
        self.root = self.run / "sample" / "block"
        self.root.mkdir(parents=True)
        self.reader = output_review.OutputReview()
        self.event = dict(event="ohmyrasp-detection", timestamp=1, algorithm="sample", hook="api",
                          details={"private": "SHOULD_NOT_APPEAR"}, action="log")
        self.line = json.dumps(self.event)

    def read(self, *, arm="block", console=None, recorded="", xml=None):
        data = self.line if xml is None else xml
        (self.root / "test.console.log").write_text(self.line if console is None else console)
        (self.root / "events.jsonl").write_text(recorded)
        suite = ET.Element("testsuite", name="private", hostname="corpus-" + arm)
        node = ET.SubElement(suite, "testcase", name="normal", classname="Example")
        ET.SubElement(node, "system-err").text = data
        with zipfile.ZipFile(self.root / "junit.zip", "w") as z:
            z.writestr("TEST-Example.xml", ET.tostring(suite))
        files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in self.root.iterdir() if p.name != "files.json"}
        table = json.dumps(files).encode()
        (self.root / "files.json").write_bytes(table)
        self.manifest = {"phases": {"sample/block": dict(files_sha256=hashlib.sha256(table).hexdigest(), junit_xml=1)}}
        return self.scan()

    def scan(self):
        return self.reader.read(self.run, "sample", self.manifest, set(), stamp)

    def test_two_copies_one_missing_record(self):
        doubled = self.line + "\n" + self.line
        row = self.read(console=doubled, xml=doubled)
        self.assertEqual(1, row["distinct"])
        self.assertNotIn("SHOULD_NOT_APPEAR", json.dumps(row))
        self.assertEqual(self.scan(), row)
        (self.root / "events.jsonl").write_text("{}")
        self.assertIsNone(self.scan())

    def test_wrong_arm_or_unmatched_streams_are_not_credited(self):
        for values in (dict(arm="baseline"), dict(console=""), dict(xml=""),
                       dict(xml=self.line.replace("private", "other")), dict(console="not JSON")):
            with self.subTest(values=values):
                self.assertIsNone(self.read(**values))

    def test_same_record_reordered_or_different_record(self):
        self.assertIsNone(self.read(recorded=json.dumps(self.event, sort_keys=True)))
        self.assertEqual(self.read(recorded=json.dumps(dict(self.event, timestamp=2)))["distinct"], 1)
