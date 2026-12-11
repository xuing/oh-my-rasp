"""Offline cohort worker selection, verifications and crash boundaries."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cohort_audit import CohortAudit, digest, encode, evidence, exclusive, summarize
from coverage_data import pinned_workloads


class CohortTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        candidate = root / "candidates/current"
        self.worker = CohortAudit(
            candidate, root / "cohort.json", root / "runs", root / "operations"
        )
        self.worker.checks.mkdir(parents=True)
        self.jar = b"benign archived identity"
        self.sha = digest(self.jar)
        self.worker.jar.write_bytes(self.jar)
        self.definition = (
            '[[app]]\nname="demo"\nwhat="ordinary test"\nrepo="local"\nref="'
            + "a" * 40
            + '"\nimage="local"\njava=17\ntest="unused"\n'
        ).encode()
        self.worker.manifest.write_bytes(self.definition)
        cohort = encode({"applications": [{"app": "demo"}]})
        self.worker.cohort.write_bytes(cohort)
        self.initial = {
            "candidate_sha256": self.sha,
            "cohort_source_sha256": digest(cohort),
            "applications": {},
        }
        self.worker.ledger.write_bytes(encode(self.initial))

    def archive(
        self,
        index,
        raw=None,
        sides=("baseline", "block"),
        state="complete",
        name="demo",
    ):
        run = f"20261211T00000{index}Z-aaaaaaaaaaaa"
        d = self.worker.runs / run
        d.mkdir(parents=True)
        blob = raw or self.definition
        (d / "apps.toml").write_bytes(blob)
        (d / "agent.jar").write_bytes(self.jar)
        (d / "run.json").write_bytes(
            encode(
                {
                    "schema": 1,
                    "selected_apps": [name],
                    "selected_arms": sides,
                    "state": state,
                    "apps_sha256": digest(blob),
                    "agent_sha256": self.sha,
                    "phases": {},
                }
            )
        )
        return d

    def test_real_offline_replay_trigger_scope_and_lock(self):
        a = self.archive(0)
        with patch.object(evidence, "offline", wraps=evidence.offline) as verify:
            self.assertEqual(self.worker.refresh(), "published")
            self.assertEqual(verify.call_count, 1)
            ledger = self.worker.ledger.read_bytes()
            self.assertEqual(
                json.loads(ledger)["applications"]["demo"]["verdict"], "incomplete"
            )
            # Neither an alias, another definition nor a single arm replaces a formal run.
            self.archive(
                1,
                self.definition.replace(b'name="demo"', b'name="extra"'),
                name="extra",
            )
            self.archive(2, self.definition + b'prepare="unused"\n')
            self.archive(3, sides=["block"])
            self.assertEqual(self.worker.refresh(), "unchanged")
            self.assertEqual(verify.call_count, 1)
            self.assertEqual(ledger, self.worker.ledger.read_bytes())
            with exclusive(self.worker.operations / "worker.lock"):
                self.assertEqual(self.worker.refresh(), "busy")
            self.assertEqual(verify.call_count, 1)
            b = self.archive(4, state="collecting")
            self.assertEqual(self.worker.refresh(), "published")
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(
                json.loads(self.worker.ledger.read_bytes())["applications"]["demo"][
                    "run"
                ],
                b.name,
            )
            # Seal an already-selected input with a deliberately damaged digest.
            meta = json.loads((b / "run.json").read_bytes())
            meta["collector_files"] = {"collector.txt": "0" * 64}
            (b / "collector.txt").write_text("ordinary data")
            (b / "run.json").write_bytes(encode(meta))
            ledger = self.worker.ledger.read_bytes()
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                self.worker.refresh()
            self.assertEqual(self.worker.ledger.read_bytes(), ledger)
            self.assertEqual(
                json.loads((self.worker.operations / "status.json").read_bytes())[
                    "status"
                ],
                "failed",
            )
            meta["collector_files"] = {
                "collector.txt": hashlib.sha256(b"ordinary data").hexdigest()
            }
            (b / "run.json").write_bytes(encode(meta))
            self.assertEqual(self.worker.refresh(), "published")
            self.assertEqual(verify.call_count, 4)
            # Content-addressed history still selects the old definition after a recipe change.
            self.worker.manifest.write_bytes(self.definition + b'prepare="new"\n')
            self.assertIn(
                "demo", pinned_workloads(self.worker.ledger, json.loads(ledger), [])
            )
            self.assertEqual(self.worker.refresh(), "published")
            self.assertEqual(verify.call_count, 4)
            self.assertEqual(
                json.loads(self.worker.ledger.read_bytes())["counts"], {"not-run": 1}
            )
            self.worker.manifest.write_bytes(self.definition)
            self.assertEqual(self.worker.refresh(), "published")
            self.assertEqual(verify.call_count, 4)
            with patch.object(evidence, "verifier_sha256", return_value="c" * 64):
                self.assertEqual(self.worker.refresh(), "published")
                self.assertEqual(verify.call_count, 5)

    def test_concurrent_phase_change_keeps_previous_ledger_and_cache_clean(self):
        d = self.archive(0)
        offline = evidence.offline

        def changed(*args):
            result = offline(*args)
            meta = json.loads((d / "run.json").read_bytes())
            meta["state"] = "interrupted"
            (d / "run.json").write_bytes(encode(meta))
            return result

        with patch.object(evidence, "offline", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "changed during replay"):
                self.worker.refresh()
        self.assertEqual(json.loads(self.worker.ledger.read_bytes()), self.initial)
        self.assertEqual(list((self.worker.operations / "groups").glob("*.json")), [])

    def test_shared_filesystem_lock_contention_is_reported_as_busy(self):
        with patch(
            "cohort_audit.fcntl.flock",
            side_effect=PermissionError(13, "SMB lock conflict"),
        ):
            self.assertEqual(self.worker.refresh(), "busy")
        self.assertEqual(json.loads(self.worker.ledger.read_bytes()), self.initial)

    def test_raw_requirements_and_disagreements(self):
        sha = "1" * 64
        agreed = {
            "test_counts_match": True,
            "test_statuses_match": True,
            "detection_groups_match": True,
            "jvm_starts_match": True,
        }
        result = {
            "archive_state": "collecting",
            "comparisons": [
                dict(app="demo", arm="block", agent_sha256=sha, verdict="clean")
            ],
            "recomputed_from": {
                f"demo/{k}": {
                    "tests": "JUnit XML",
                    "events": "raw",
                    "agreement": dict(agreed),
                }
                for k in ("baseline", "block")
            },
        }

        def verdict():
            return summarize(result, ["demo"], sha)["demo"]["verdict"]

        self.assertEqual(verdict(), "clean")
        result["recomputed_from"]["demo/block"]["events"] = "saved summary"
        self.assertEqual(verdict(), "incomplete")
        result["recomputed_from"]["demo/block"]["agreement"]["jvm_starts_match"] = False
        self.assertEqual(verdict(), "parser-disagreement")
