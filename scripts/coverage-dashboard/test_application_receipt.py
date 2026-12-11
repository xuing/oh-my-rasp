"""The public verdict must be bound to a single candidate and its immutable pair, not a batch clock."""

import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from coverage_data import DashboardData
from server import ROOT, Snapshots

RUN = "20261211T012345Z-abcdef123456"
SHA = "1" * 64
CURRENT = "2" * 64
OLD = "3" * 64


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ApplicationReceiptTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.run = root / "jvm-evidence" / RUN
        self.app = self.run / "openmrs"
        self.app.mkdir(parents=True)
        workload = (ROOT / "java-agent/acceptance/corpus/apps.toml").read_bytes()
        (self.run / "apps.toml").write_bytes(workload)
        digest = hashlib.sha256(workload).hexdigest()
        self.meta = {
            "agent_sha256": SHA,
            "apps_sha256": digest,
            "selected_apps": ["openmrs", "dropwizard"],
            "selected_arms": ["baseline", "block"],
            "state": "collecting",
            "phases": {},
        }
        phases = {}
        provenance = {}
        for arm in ("baseline", "block"):
            path = self.app / arm
            path.mkdir()
            summary = {
                "tests": {"total": 2, "failed": 0},
                "agent": {"starts": {"java8": 1} if arm == "block" else {}},
                "detections": [],
            }
            files = {
                "summary.json": write(path / "summary.json", summary),
                "tests.json": write(
                    path / "tests.json", {"a": "passed", "b": "passed"}
                ),
            }
            # Opaque raw files: the dashboard only checks the verifier's declared provenance against the phase manifest.
            (path / "junit.zip").write_bytes(b"example raw file")
            files["junit.zip"] = hashlib.sha256(
                (path / "junit.zip").read_bytes()
            ).hexdigest()
            checks = {"test_counts_match": True, "test_statuses_match": True}
            if arm == "block":
                (path / "events.jsonl").write_bytes(b"")
                files["events.jsonl"] = hashlib.sha256(b"").hexdigest()
                checks.update(jvm_starts_match=True, detection_groups_match=True)
            phases[arm] = write(path / "files.json", files)
            self.meta["phases"]["openmrs/" + arm] = {
                "summary_present": True,
                "files_sha256": phases[arm],
                "junit_xml": 1,
            }
            provenance["openmrs/" + arm] = {
                "tests": "JUnit XML",
                "events": "raw" if arm == "block" else "saved summary",
                "agreement": checks,
            }
        write(self.run / "run.json", self.meta)
        write(
            root / "fix-old/corpus-progress.json",
            {"applications": [{"app": "openmrs"}, {"app": "dropwizard"}]},
        )
        row = {
            "app": "openmrs",
            "arm": "block",
            "agent_sha256": SHA,
            "verdict": "clean",
            "tests": 2,
            "baseline_tests": 2,
            "events": 0,
            "detections": 0,
            "blocked": 0,
            "lines": {"java8": 1},
            "private": "PRIVATE marker",
        }
        self.receipt = {
            "schema": 1,
            "run": RUN,
            "app": "openmrs",
            "candidate_sha256": SHA,
            "workload_sha256": digest,
            "phase_sha256": phases,
            "verifier_sha256": CURRENT,
            "checked_utc": "2026-12-11T10:00:00+00:00",
            "result": {
                "agent_sha256": SHA,
                "archive_state": "collecting",
                "workload_sha256": digest,
                "verified_phase_sha256": {"openmrs/" + a: d for a, d in phases.items()},
                "missing_phases": [],
                "comparisons": [row, dict(row, arm="monitor")],
                "recomputed_from": provenance,
            },
        }
        data = DashboardData(ROOT, root, [], None)
        data.corpus.compare = lambda *_: {"agent_sha256": SHA, "verdict": "clean"}
        self.store = Snapshots(data, root / "export/index.html")
        mocked = patch("pair_receipts.verifier_function", return_value=lambda: CURRENT)
        mocked.start()
        self.addCleanup(mocked.stop)
        self.latest = self.app / "verification.json"

    def rows(self):
        self.store.refresh()
        self.assertNotIn(b"PRIVATE marker", self.store.snapshot[1])
        return json.loads(self.store.snapshot[1])["builds"][SHA]

    def test_refresh_without_candidate_ledger_and_with_later_batch_state(self):
        self.assertIsNone(self.rows()["openmrs"][0]["offline"])
        write(self.latest, self.receipt)
        r = self.rows()["openmrs"][0]
        self.assertEqual(
            (r["state"], r["source"], r["verdict"]),
            ("collecting", "application", "clean"),
        )
        self.assertTrue(
            r["offline"]["baseline"]["xmlMatched"]
            and r["offline"]["block"]["eventsMatched"]
        )
        for state in ("complete", "interrupted"):
            self.meta["state"] = state
            write(self.run / "run.json", self.meta)
            rows = self.rows()
            self.assertEqual(
                (rows["openmrs"][0]["state"], rows["openmrs"][0]["source"]),
                (state, "application"),
            )
            self.assertIsNone(rows["dropwizard"][0]["offline"])

    def test_empty_zip_binds_to_zero_reports_without_an_xml_pass(self):
        root = self.app / "baseline"
        archive = root / "junit.zip"
        with zipfile.ZipFile(archive, "w"):
            pass
        index = json.loads((root / "files.json").read_bytes())
        index["junit.zip"] = hashlib.sha256(archive.read_bytes()).hexdigest()
        seal = write(root / "files.json", index)
        phase = self.meta["phases"]["openmrs/baseline"]
        phase.update(files_sha256=seal, junit_xml=0)
        self.receipt["phase_sha256"]["baseline"] = seal
        self.receipt["result"]["verified_phase_sha256"]["openmrs/baseline"] = seal
        origin = self.receipt["result"]["recomputed_from"]["openmrs/baseline"]
        origin["tests"] = "empty JUnit archive"
        write(self.run / "run.json", self.meta)
        write(self.latest, self.receipt)
        row = self.rows()["openmrs"][0]
        self.assertEqual(row["source"], "application")
        baseline = row["offline"]["baseline"]
        self.assertTrue(baseline["emptyXmlArchive"])
        self.assertFalse(baseline["xml"])
        self.assertFalse(baseline["xmlMatched"])
        self.assertTrue(row["offline"]["block"]["xml"])
        for bad in (None, False, 1):
            phase["junit_xml"] = bad
            write(self.run / "run.json", self.meta)
            self.assertIsNone(self.rows()["openmrs"][0]["offline"])
        phase["junit_xml"] = 0
        write(self.run / "run.json", self.meta)
        self.assertIsNotNone(self.rows()["openmrs"][0]["offline"])
        self.rows()  # stabilize the file watcher before changing only the sealed material
        archive.unlink()
        self.assertIsNone(self.rows()["openmrs"][0]["offline"])
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("unexpected.xml", "<testsuite/>")
        self.assertIsNone(self.rows()["openmrs"][0]["offline"])
        # The legacy run-named report cannot restore a disproved empty-ZIP claim.
        self.latest.unlink()
        check = self.run.parents[1] / "candidate/checks"
        write(
            check / "application-set.json",
            {
                "candidate_sha256": SHA,
                "applications": {"openmrs": {"run": RUN, "verdict": "incomplete"}},
            },
        )
        write(check / (RUN + "-offline.json"), self.receipt["result"])
        self.assertIsNone(self.rows()["openmrs"][0]["offline"])
        with zipfile.ZipFile(archive, "w"):
            pass
        self.assertTrue(
            self.rows()["openmrs"][0]["offline"]["baseline"]["emptyXmlArchive"]
        )

    def test_current_version_beats_later_written_old_files_and_conflicts_are_explicit(
        self,
    ):
        historical = copy.deepcopy(self.receipt)
        historical.update(verifier_sha256=OLD, checked_utc="2026-12-11T14:00:00+00:00")
        historical["result"]["comparisons"][0]["verdict"] = "different-outcomes"
        write(self.app / ("verification." + CURRENT + ".json"), self.receipt)
        write(self.latest, historical)
        os.utime(self.latest, (2000000000, 2000000000))
        row = self.rows()["openmrs"][0]
        self.assertEqual(
            (row["verdict"], row["verification"]["verifier"]), ("clean", CURRENT)
        )
        self.assertEqual(row["priorVerifications"][0]["verdict"], "different-outcomes")
        later = copy.deepcopy(self.receipt)
        later["checked_utc"] = "2026-12-11T11:00:00Z"
        later["result"]["recomputed_from"]["openmrs/block"]["agreement"][
            "jvm_starts_match"
        ] = False
        write(self.latest, later)
        row = self.rows()["openmrs"][0]
        self.assertEqual(row["verdict"], "parser-disagreement")
        self.assertTrue(row["offline"]["block"]["mismatch"])
        self.latest.unlink()
        self.assertEqual(self.rows()["openmrs"][0]["verdict"], "clean")
        (self.app / ("verification." + CURRENT + ".json")).unlink()
        write(self.latest, historical)
        row = self.rows()["openmrs"][0]
        self.assertEqual(
            (row["source"], row["verification"], row["offline"]),
            ("comparison", None, None),
        )

    def test_equal_time_current_receipts_with_conflicting_verdicts_cannot_certify(self):
        write(self.app / ("verification." + CURRENT + ".json"), self.receipt)
        competing = copy.deepcopy(self.receipt)
        competing["result"]["comparisons"][0]["verdict"] = "different-outcomes"
        write(self.latest, competing)
        row = self.rows()["openmrs"][0]
        self.assertEqual(
            (row["verdict"], row["source"], row["offline"]),
            ("parser-disagreement", "conflict", None),
        )

    def test_bound_current_receipt_takes_precedence_over_a_newly_written_legacy_report(
        self,
    ):
        checks = self.run.parent.parent / "candidate/checks"
        write(
            checks / "application-set.json",
            {
                "candidate_sha256": SHA,
                "applications": {
                    "openmrs": {"run": RUN, "verdict": "different-outcomes"}
                },
            },
        )
        write(self.latest, self.receipt)
        legacy = copy.deepcopy(self.receipt["result"])
        legacy["comparisons"][0]["verdict"] = "different-outcomes"
        write(checks / (RUN + "-offline.json"), legacy)
        row = self.rows()["openmrs"][0]
        self.assertEqual(
            (
                row["source"],
                row["verdict"],
                row["ledgerVerdict"],
                row["legacyOfflineVerdict"],
            ),
            ("application", "clean", "different-outcomes", "different-outcomes"),
        )
        self.assertTrue(row["legacyOfflineArms"]["baseline"]["xmlMatched"])
        self.latest.unlink()
        row = self.rows()["openmrs"][0]
        self.assertEqual(
            (row["source"], row["verdict"]), ("offline", "different-outcomes")
        )

    def test_invalid_candidate_scope_inputs_and_raw_claims_cannot_certify_a_pair(self):
        cases = [
            (("schema",), True),
            (("run",), "other"),
            (("app",), "dropwizard"),
            (("candidate_sha256",), OLD),
            (("workload_sha256",), OLD),
            (("phase_sha256", "baseline"), OLD),
            (("verifier_sha256",), "short"),
            (("checked_utc",), "yesterday"),
            (("result", "agent_sha256"), OLD),
            (("result", "workload_sha256"), OLD),
            (("result", "verified_phase_sha256", "openmrs/block"), OLD),
            (("result", "comparisons", 0, "arm"), "monitor"),
            (("result", "comparisons", 1, "arm"), "block"),
            (("result", "comparisons", 0, "app"), "dropwizard"),
            (("result", "comparisons", 0, "agent_sha256"), OLD),
            (("result", "missing_phases"), ["openmrs/block"]),
            (
                (
                    "result",
                    "recomputed_from",
                    "openmrs/block",
                    "agreement",
                    "test_counts_match",
                ),
                "true",
            ),
            (("result", "recomputed_from", "openmrs/baseline", "events"), "raw"),
        ]
        for keys, value in cases:
            with self.subTest(keys=keys):
                broken = copy.deepcopy(self.receipt)
                nested = broken
                for key in keys[:-1]:
                    nested = nested[key]
                nested[keys[-1]] = value
                write(self.latest, broken)
                row = self.rows()["openmrs"][0]
                self.assertIsNone(row["offline"])
                self.assertEqual(row["invalidVerifications"], 1)
        self.latest.unlink()
        write(self.app / ("verification." + OLD + ".json"), self.receipt)
        self.assertIsNone(self.rows()["openmrs"][0]["offline"])

    def test_only_a_full_agreement_proves_raw_replay(self):
        record = copy.deepcopy(self.receipt)
        del record["result"]["recomputed_from"]["openmrs/block"]["agreement"][
            "detection_groups_match"
        ]
        write(self.latest, record)
        row = self.rows()["openmrs"][0]
        self.assertFalse(row["offline"]["block"]["eventsMatched"])
        record["result"]["recomputed_from"]["openmrs/baseline"]["tests"] = (
            "saved statuses"
        )
        write(self.latest, record)
        self.assertFalse(self.rows()["openmrs"][0]["offline"]["baseline"]["xml"])
        record["result"]["comparisons"][0]["detections"] = 1
        write(self.latest, record)
        row = self.rows()["openmrs"][0]
        self.assertEqual(
            (row["source"], row["verdict"], row["offline"]),
            ("conflict", "parser-disagreement", None),
        )
