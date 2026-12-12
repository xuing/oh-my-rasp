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
        self.pack = dict(schema=1, reference_sha256=self.reference, application_ledger_sha256="a" * 64, cases={app: dict(status="clean", run="recorded")},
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
            if identity != self.reference:
                phases = {"baseline": "b" * 64, "block": "c" * 64}
                record = dict(run="20261212T013050Z-abcdef123456", receipt_sha256="1" * 64, status="clean",
                              paired=True, phase_sha256=phases, tests=11, blocked=0,
                              worker_options=dict(phase_sha256=phases, baseline={"mismatched_workers": 0},
                                                  block={"mismatched_workers": 0}))
                sample = dict(record, application="reports", workload_sha256="d" * 64, tests=3,
                              run="20261212T030000Z-abcdef123456")
                cross = encode(dict(schema=1, reference_sha256=identity, basis_ledger_sha256="a" * 64,
                                    samples={"sample/reports/" + sample["run"]: sample},
                                    application_ledger_sha256="2" * 64, cases={app: record}))
                (target / (digest(cross) + ".json")).write_bytes(cross)
                report["measurements_sha256"] = digest(cross)
                report["cases"][app]["measured_samples"] = {
                    sample["run"]: dict(workload_sha256="d" * 64, tests=3, blocked=0, behavior="clean")}
                report["cases"][app].update(behavior="clean", measured_status="clean", measured_tests=11,
                                            measured_blocks=0, measured_run=record["run"])
            raw = encode(report)
            self.receipt = target / ("layers-" + digest(raw) + ".json")
            self.receipt.write_bytes(raw)
            (target / "latest-layers.json").write_bytes(encode(dict(schema=1, report_sha256=digest(raw))))

    def test_preparation_deduplicates_pack_metadata_and_excludes_private_literals(self):
        with closing(sqlite3.connect(":memory:")) as db:
            indexer.build(db, self.root)
            self.assertEqual(3, db.execute("pragma user_version").fetchone()[0])
            self.assertEqual([("recorded", "20261212T013050Z-abcdef123456", 11, 0)], db.execute(
                "SELECT reference_run,run,tests,blocked FROM application_pairs JOIN cases USING(candidate,scenario)"
            ).fetchall())
            self.assertEqual([("20261212T030000Z-abcdef123456", 3, "clean")], db.execute(
                "SELECT run,tests,behavior FROM application_samples"
            ).fetchall())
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
