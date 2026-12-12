from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import acceptance_index as indexer
from cohort_audit import digest, encode


class IndexTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.reference = digest(b"reference")
        app = "app/reports"
        self.pack = dict(schema=1, reference_sha256=self.reference, cases={app: dict(status="clean", run="recorded")},
            detectors=dict(inputs={"i": ["17", "type", "private.Test", "-"]},
                           cases={app: dict(checks=[["i", "example", "test-class", "sealed", 1]])}))
        layer = dict(status="no-input", sources={}, rules=[], comparisons=0, differences=0)
        checks = dict(layer, status="equal", sources={"test-class": 1}, rules=["example"], comparisons=1)
        for jar in (b"reference", b"candidate"):
            identity = digest(jar)
            folder = self.root / "candidates" / ("sha256-" + identity)
            target = folder / "checks/offline-acceptance"
            target.mkdir(parents=True)
            (folder / "ohmyrasp-agent-all.jar").write_bytes(jar)
            pack_sha = digest(encode(self.pack))
            if identity == self.reference:
                (target / (pack_sha + ".json")).write_bytes(encode(self.pack))
            report = dict(layers_schema=1, selection="all", reference_sha256=self.reference, candidate_sha256=identity,
                          pack_sha256=pack_sha, seconds=0.25, cases={app: dict(reference_status="clean",
                          behavior="unverified", replay_status="no-input", shared_sources=False,
                          layers=dict(detector=checks, policy=layer, hook=layer), gaps={"missing": 1})})
            raw = encode(report)
            self.receipt = target / ("layers-" + digest(raw) + ".json")
            self.receipt.write_bytes(raw)
            (target / "latest-layers.json").write_bytes(encode(dict(schema=1, report_sha256=digest(raw))))

    def test_preparation_deduplicates_pack_metadata_and_excludes_private_literals(self):
        with closing(sqlite3.connect(":memory:")) as db:
            indexer.build(db, self.root)
            self.assertNotIn("private.Test", "\n".join(db.iterdump()))
            for table, expected in (("reports", 2), ("cases", 2), ("layers", 6), ("rules", 2), ("sources", 2),
                                    ("gaps", 2), ("classifier_inputs", 1)):
                self.assertEqual([{"n": expected}], indexer.query(db, "select count(*) as n from " + table))
            with self.assertRaises(sqlite3.DatabaseError):
                indexer.query(db, "delete from sources")
            with self.assertRaises(sqlite3.DatabaseError):
                indexer.query(db, "attach ':memory:' as secondary")

    def test_changed_receipt_cannot_be_indexed(self):
        self.receipt.write_text(json.dumps({}))
        with closing(sqlite3.connect(":memory:")) as db, self.assertRaises(ValueError):
            indexer.build(db, self.root)
