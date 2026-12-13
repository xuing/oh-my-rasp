"""Offline cohort worker selection, verifications and crash boundaries."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile
from unittest.mock import patch

import verify_pairs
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

    def complete_pair(self, selected):
        import run as corpus

        meta = json.loads((selected / "run.json").read_bytes())
        for side in ("baseline", "block"):
            root = selected / "demo" / side
            root.mkdir(parents=True)
            xml = selected / "report.xml"
            xml.write_text(
                '<testsuite><testcase classname="Demo" name="ordinary" /></testsuite>'
            )
            counts, statuses, details = corpus.parse_reports([xml], side, selected)
            with zipfile.ZipFile(root / "junit.zip", "w") as z:
                z.write(xml, "report.xml")
            events = root / "events.jsonl"
            if side == "block":
                events.write_text(
                    json.dumps(
                        {
                            "event": "ohmyrasp-java17-agent-start",
                            "startup_mode": "block",
                            "java_version": "17",
                            "timestamp": 1700000000000,
                        }
                    )
                    + "\n"
                )
            agent = corpus.parse_events(events)
            signals = agent.pop("detections")
            agent.update(start_failed=0, skipped=0, launcher_samples=[])
            summary = dict(
                app="demo",
                arm=side,
                tests={**counts, **details, "report_files": 1},
                image="local",
                ref="a" * 40,
                command="unused",
                seconds=1.0,
                timed_out=False,
                exit_code=0,
                image_id="ordinary-image",
                agent=agent,
                detections=signals,
                identity={"sha256": self.sha} if side == "block" else None,
            )
            (root / "summary.json").write_bytes(encode(summary))
            (root / "tests.json").write_bytes(encode(statuses))
            files = {p.name: digest(p.read_bytes()) for p in root.iterdir()}
            (root / "files.json").write_bytes(encode(files))
            meta["phases"]["demo/" + side] = {
                "files_sha256": digest(encode(files)),
                "summary_present": True,
                "jfr_files": 0,
                "sampled_processes": 0,
            }
        (selected / "run.json").write_bytes(encode(meta))

    def test_first_ledger_requires_selected_hashes_and_verified_candidate_originals(
        self,
    ):
        worker = self.worker
        worker.ledger.unlink()
        candidate = worker.checks.parent
        source = worker.checks / "complete-applications/workloads.toml"
        source.parent.mkdir()
        worker.manifest.rename(source)
        opts = {
            "candidate_sha": self.sha,
            "cohort_sha": digest(worker.cohort.read_bytes()),
            "workload_file": "complete-applications/workloads.toml",
        }
        args = (candidate, worker.cohort, worker.runs, worker.operations)
        with self.assertRaisesRegex(ValueError, "requires explicit"):
            worker.refresh()
        for wrong in ("candidate_sha", "cohort_sha"):
            with self.assertRaisesRegex(ValueError, "explicitly selected"):
                CohortAudit(*args, **{**opts, wrong: "f" * 64}).refresh()
        worker = CohortAudit(*args, **opts)
        old, selected = self.archive(0), self.archive(1)
        m = json.loads((old / "run.json").read_bytes())
        m["agent_sha256"] = "f" * 64
        (old / "run.json").write_bytes(encode(m))
        with self.assertRaisesRegex(ValueError, "first independently verified"):
            worker.refresh()
        self.assertFalse(worker.ledger.exists())

        self.complete_pair(selected)
        with patch.object(evidence, "offline", wraps=evidence.offline) as verify:
            self.assertEqual(worker.refresh(), "published")
            verify.assert_called_once_with(selected, ["demo"], None)
            self.assertEqual(worker.refresh(), "unchanged")
        ledger = json.loads(worker.ledger.read_bytes())
        self.assertEqual(ledger["candidate_sha256"], self.sha)
        row = ledger["applications"]["demo"]
        self.assertTrue(row["raw_junit_both"])
        self.assertEqual(
            (row["run"], row["tests"], row["baseline_tests"]), (selected.name, 1, 1)
        )
        self.assertNotIn(old.name, json.dumps(ledger))
        self.assertFalse(
            list((worker.checks / "cohort-history").glob("application-set-*.json"))
        )

    def test_paired_verification_and_cohort_share_one_raw_read(self):
        folder = self.archive(0)
        self.complete_pair(folder)
        pair, = verify_pairs.pairs(self.worker.runs, self.sha)
        with patch.object(evidence, "offline", wraps=evidence.offline) as verify:
            cold = verify_pairs.verify(pair, self.worker.operations, False)
            self.assertEqual("published", cold["status"])
            self.assertEqual("published", self.worker.refresh())
            warm = verify_pairs.verify(pair, self.worker.operations, False)
            self.assertEqual("reused", warm["status"])
            self.assertEqual(cold["result_sha256"], warm["result_sha256"])
            verify.assert_called_once_with(folder, ["demo"], None)
            self.assertEqual("verified", verify_pairs.verify(pair, self.worker.operations, True)["status"])
            self.assertEqual(2, verify.call_count)

    def test_sealed_run_may_have_a_receipt_from_before_the_batch_closed(self):
        folder = self.archive(0, state="collecting")
        self.complete_pair(folder)
        evidence.publish_pair(folder, "demo")
        self.assertEqual([], list(verify_pairs.pairs(self.worker.runs, self.sha)))
        info = json.loads((folder / "run.json").read_bytes())
        (folder / "run.json").write_bytes(encode(dict(info, state="complete")))
        pair, = verify_pairs.pairs(self.worker.runs, self.sha)
        self.assertEqual("verified", verify_pairs.verify(pair, self.worker.operations, False)["status"])
        path = folder / "demo" / ("verification." + pair.verifier + ".json")
        recorded = json.loads(path.read_bytes())
        recorded["result"]["comparisons"][0]["verdict"] = "other"
        path.write_bytes(encode(recorded))
        with self.assertRaisesRegex(ValueError, "differs"):
            verify_pairs.verify(pair, self.worker.operations, False)

    def test_preverification_rejects_moved_inputs_and_tampered_files(self):
        folder = self.archive(0)
        self.complete_pair(folder)
        pair, = verify_pairs.pairs(self.worker.runs, self.sha)
        self.assertEqual([], list(verify_pairs.pairs(self.worker.runs, "0"*64)))
        verify_pairs.verify(pair, self.worker.operations, False)
        groups, = (self.worker.operations / "groups").glob("*.json")
        groups.write_text("{}")
        self.assertEqual("verified", verify_pairs.verify(pair, self.worker.operations, False)["status"])
        (folder / "demo" / "block" / "events.jsonl").write_text("")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            verify_pairs.verify(pair, self.worker.operations, True)
        (folder / "run.json").write_text("{}")
        with self.assertRaises(verify_pairs.InputsChanged):
            verify_pairs.verify(pair, self.worker.operations, False)

    def test_parallel_verification_keeps_supplementary_work_separate(self):
        self.complete_pair(self.archive(0))
        self.complete_pair(self.archive(1, raw=self.definition.replace(b"unused", b"subset")))
        self.archive(2, sides=("baseline",))
        project = self.worker.runs.parent
        (project / "evidence").mkdir()
        self.worker.runs = self.worker.runs.rename(project / "evidence/jvm-evidence")
        self.worker.operations = project / "operations/cohort-audits" / ("sha256-" + self.sha)
        first = verify_pairs.refresh(project, self.sha, 2)
        self.assertEqual(2, first["pairs"])
        self.assertEqual({"published"}, {r["status"] for r in first["results"]})
        warm = verify_pairs.refresh(project, self.sha, 2)
        self.assertEqual({"reused"}, {r["status"] for r in warm["results"]})
        with patch.object(evidence, "offline", side_effect=AssertionError("duplicate read")):
            self.assertEqual("published", self.worker.refresh())
        ledger = json.loads(self.worker.ledger.read_bytes())
        self.assertEqual(first["results"][0]["run"], ledger["applications"]["demo"]["run"])
        with exclusive(self.worker.operations / "worker.lock"), self.assertRaisesRegex(ValueError, "Another audit"):
            verify_pairs.refresh(project, self.sha, 2)

    def test_retry_keeps_last_completed_pair_visible_until_it_finishes(self):
        old = self.archive(0)
        info = json.loads((old / "run.json").read_bytes())
        info["phases"] = {"demo/" + arm: {"summary_present": True} for arm in ("baseline", "block")}
        (old / "run.json").write_bytes(encode(info))
        new = self.archive(1, state="collecting")
        _, _, selected, attempts, _ = self.worker.plan(self.initial)
        self.assertEqual(selected["demo"], old.name)
        self.assertEqual([entry["run"] for entry in attempts["demo"]], [old.name, new.name])
        info = json.loads((new / "run.json").read_bytes())
        info["state"] = "complete"
        (new / "run.json").write_bytes(encode(info))
        self.assertEqual(self.worker.plan(self.initial)[2]["demo"], new.name)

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
            self.assertEqual(self.worker.refresh(), "unchanged")
            sample = self.archive(2, self.definition + b'prepare="unused"\n', state="collecting")
            self.archive(3, sides=["block"])
            self.assertEqual(self.worker.refresh(), "published")
            meta = json.loads((sample / "run.json").read_bytes())
            meta["state"] = "complete"
            (sample / "run.json").write_bytes(encode(meta))
            self.assertEqual(self.worker.refresh(), "published")
            row = json.loads(self.worker.ledger.read_bytes())["applications"]["demo"]
            self.assertEqual(row["run"], a.name)
            self.assertIn(dict(run=sample.name, state="complete", eligible=False, reason="different-workload"), row["attempts"])
            self.assertEqual(self.worker.refresh(), "unchanged")
            self.assertEqual(verify.call_count, 1)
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

    def test_sibling_phase_or_later_run_does_not_discard_verified_row(self):
        worker = self.worker
        other = self.definition.replace(b'name="demo"', b'name="other"')
        raw = self.definition + other
        worker.manifest.write_bytes(raw)
        cohort = encode({"applications": [{"app": "demo"}, {"app": "other"}]})
        worker.cohort.write_bytes(cohort)
        self.initial["cohort_source_sha256"] = digest(cohort)
        worker.ledger.write_bytes(encode(self.initial))
        d = self.archive(0, raw=raw, state="collecting")
        meta = json.loads((d / "run.json").read_bytes())
        meta["selected_apps"] = ["demo", "other"]
        (d / "run.json").write_bytes(encode(meta))
        offline = evidence.offline

        def sibling_finishes(run, apps, as_json):
            result = offline(run, apps, as_json)
            if apps == ["demo"]:
                files = d / "other/prepare/files.json"
                files.parent.mkdir(parents=True)
                files.write_bytes(encode({}))
                meta["phases"]["other/prepare"] = {"files_sha256": digest(encode({}))}
                meta["runtime_images"] = {"sha256:" + "a" * 64: "a" * 64}
                meta["state"] = "complete"
                (d / "run.json").write_bytes(encode(meta))
            return result

        with patch.object(evidence, "offline", side_effect=sibling_finishes) as replay:
            self.assertEqual(worker.refresh(), "published")
            self.assertEqual(replay.call_count, 1)
        x = json.loads(worker.ledger.read_bytes())
        self.assertEqual(x["applications"]["demo"]["batch_state"], "complete")
        self.assertEqual(x["offline_review"]["pending_applications"], ["other"])
        self.assertEqual(set(x["offline_review"]["rows"]), {"demo"})
        self.assertEqual(x["applications"]["other"]["run"], d.name)
        self.assertNotIn("raw_junit_both", x["applications"]["other"])

        # A newer run for the same application appears while the older row replays.
        def new_selection(run, apps, as_json):
            result = offline(run, apps, as_json)
            self.archive(1, raw=raw, name="other")
            return result

        with patch.object(evidence, "offline", side_effect=new_selection) as replay:
            self.assertEqual(worker.refresh(), "published")
            self.assertEqual(replay.call_count, 1)
        y = json.loads(worker.ledger.read_bytes())
        self.assertEqual(
            x["offline_review"]["rows"]["demo"], y["offline_review"]["rows"]["demo"]
        )
        self.assertEqual(y["offline_review"]["pending_applications"], ["other"])
        self.assertEqual(len(y["applications"]["other"]["attempts"]), 2)
        self.assertNotEqual(y["applications"]["other"]["run"], d.name)
        with patch.object(evidence, "offline", wraps=offline) as replay:
            self.assertEqual(worker.refresh(), "published")
            self.assertEqual(replay.call_count, 1)
            self.assertEqual(worker.refresh(), "unchanged")
        z = json.loads(worker.ledger.read_bytes())
        self.assertFalse(z["offline_review"]["pending_applications"])
        self.assertEqual(set(z["offline_review"]["rows"]), {"demo", "other"})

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
