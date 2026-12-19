import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from archive_ci_summaries import archived_summaries, collect, observations, summary_member
from coverage_data import case_evidence, runner_summaries, script_id
import vulhub_runner
import report_observations


class ArchiveSummaryTests(unittest.TestCase):
    head = "a" * 40
    time = "20260101T000000Z"

    def observation(self, **changes):
        doc = dict(schema=1, run_id=self.time, agent_sha256="b"*64, script="sample/java11.sh",
                   script_sha256="c"*64, baseline_confirmed=True, protected_step_completed=True,
                   events_complete=True, prevented=False,
                   events=[dict(phase="test", action="log", algorithm="report")])
        return doc | changes

    def write_report(self, directory):
        result = vulhub_runner.TargetResult("sample/java11.sh", "passed", 0, 0.1, [], [], [], 1, "sample.log")
        meta = dict(run_id=self.time, shard="1/1", git_head=self.head, cache_dir=".")
        summary, _ = vulhub_runner.write_reports(directory, meta, [result])
        return summary.read_bytes()

    def test_report_references_only_existing_measured_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            plain = json.loads(self.write_report(directory))["results"][0]
            self.assertNotIn("protection_sha256", plain)
            self.assertNotIn("agent_sha256", plain)
            data = json.dumps(self.observation()).encode()
            digest = hashlib.sha256(data).hexdigest()
            (directory / "observations").mkdir()
            path = directory / "observations" / (digest + ".json")
            path.write_bytes(data)
            saved = json.loads(self.write_report(directory))["results"][0]
            self.assertEqual(("b"*64, digest), (saved["agent_sha256"], saved["protection_sha256"]))
            self.assertNotIn("events", saved)
            path.write_bytes(data+b" ")
            with self.assertRaises(ValueError):
                self.write_report(directory)

    def test_incomplete_or_ambiguous_scope_cannot_supply_a_report(self):
        for changes in (dict(run_id="20260102T000000Z"), dict(events_complete=False), dict(prevented=True),
                        dict(events=[dict(phase="test", action="log", algorithm="report", argument="private")]),
                        dict(events=[dict(phase="setup", action="log", algorithm="report")])):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp) / "observations"
                folder.mkdir()
                doc = json.dumps(self.observation(**changes)).encode()
                (folder / (hashlib.sha256(doc).hexdigest() + ".json")).write_bytes(doc)
                with self.assertRaises(ValueError):
                    self.write_report(folder.parent)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "observations"
            folder.mkdir()
            for events in ([], self.observation()["events"]):
                doc = json.dumps(self.observation(events=events)).encode()
                (folder / (hashlib.sha256(doc).hexdigest() + ".json")).write_bytes(doc)
            with self.assertRaisesRegex(ValueError, "Multiple observations"):
                self.write_report(folder.parent)

    def test_zip_rejects_wrong_source_or_missing_member(self):
        data = json.dumps(self.observation()).encode()
        digest = hashlib.sha256(data).hexdigest()
        row = dict(script="sample/java11.sh", agent_sha256="b"*64, protection_sha256=digest)
        for name, bad in (("wrong-folder", {}), (self.time, dict(script="sample/other.sh")),
                          (self.time, dict(agent_sha256="d"*64)), (self.time, dict(protection_sha256="../other"))):
            with self.subTest(name=name, bad=bad):
                doc = json.dumps(dict(meta=dict(run_id=self.time), results=[row | bad])).encode()
                raw = io.BytesIO()
                with zipfile.ZipFile(raw, "w") as bundle:
                    bundle.writestr(name + "/observations/" + digest + ".json", data)
                with self.assertRaises(ValueError):
                    list(observations(raw.getvalue(), doc))

    def test_conflicting_report_and_row_builds_never_establish_an_outcome(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = json.dumps(self.observation()).encode()
            digest = hashlib.sha256(data).hexdigest()
            name = "observations/" + digest + ".json"
            (root / "observations").mkdir()
            (root / name).write_bytes(data)
            plain = json.loads(self.write_report(root))
            for conflict in (dict(agent_sha256="d"*64), dict(protection_sha256="f"*64)):
                with self.assertRaises(ValueError):
                    report_observations.attach(root, plain["meta"], [plain["results"][0] | conflict])
            plain["meta"]["agent_sha256"] = "d" * 64
            summary = json.dumps(plain).encode()
            (root / "summary.json").write_bytes(summary)
            sources = {"sample/java11.sh": dict(scriptSha="c"*64, rules=["report"])}
            earlier = root / "earlier"
            (earlier / "observations").mkdir(parents=True)
            stamp = "20251231T235959Z"
            for build in ("b"*64, "d"*64):
                raw = json.dumps(self.observation(agent_sha256=build, run_id=stamp)).encode()
                token = hashlib.sha256(raw).hexdigest()
                (earlier / "observations" / (token + ".json")).write_bytes(raw)
                row = dict(script="sample/java11.sh", agent_sha256=build, status="passed", protection_sha256=token)
                (earlier / (build + ".json")).write_text(json.dumps(dict(meta=dict(run_id=stamp), results=[row])))
            past = sorted(earlier.glob("*.json"))
            previous, errors = case_evidence(sources, past, {}, {"report":"report"})
            self.assertEqual(0, errors)
            self.assertEqual(["log", "log"], [v["verifiedAction"] for v in
                             previous[script_id("sample/java11.sh")]["receipts"].values()])
            cases, errors = case_evidence(sources, [*past, root / "summary.json"], {}, {"report":"report"})
            self.assertEqual(1, errors)
            for receipt in cases[script_id("sample/java11.sh")]["receipts"].values():
                self.assertNotIn("verifiedAction", receipt)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as bundle:
                bundle.writestr(self.time + "/" + name, data)
            with self.assertRaises(ValueError):
                list(observations(buf.getvalue(), summary))

    def test_referenced_observation_survives_ci_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = json.dumps(self.observation()).encode()
            digest = hashlib.sha256(data).hexdigest()
            name = "observations/" + digest + ".json"
            (root / "observations").mkdir()
            (root / name).write_bytes(data)
            result = self.write_report(root)
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as bundle:
                bundle.writestr(self.time + "/summary.json", result)
                bundle.writestr(self.time + "/" + name, data)
                bundle.writestr(self.time + "/observations/" + "a"*64 + ".json", "unreferenced")
            raw = out.getvalue()
            run = dict(id=5, head_sha=self.head, status="completed", html_url="https://example.test/run",
                       run_attempt=1, event="schedule", conclusion="success")
            item = dict(name="vulhub-report-shard-1", id=7, workflow_run=dict(id=5, head_sha=self.head),
                        digest="sha256:"+hashlib.sha256(raw).hexdigest())
            with patch("archive_ci_summaries.fetch", side_effect=[
                    json.dumps(run).encode(), json.dumps(dict(total_count=1, artifacts=[item])).encode(), raw]):
                collect("test/repo", 5, self.head, root / "history")
            file, = archived_summaries(root / "history")
            self.assertEqual([file.parent / name], list((file.parent / "observations").iterdir()))
            self.assertEqual(data, (file.parent / name).read_bytes())
            sources = {"sample/java11.sh": dict(scriptSha="c"*64, rules=["report"])}
            cases, errors = case_evidence(sources, [file], {}, {"report":"report"})
            self.assertEqual(0, errors)
            receipt = cases[script_id("sample/java11.sh")]["receipts"]["b"*64]
            self.assertEqual(("log", digest), (receipt["verifiedAction"], receipt["verifiedObservation"]))
            (file.parent / name).write_bytes(data + b" ")
            with self.assertRaises(ValueError):
                archived_summaries(root / "history")

    def bundle(self, alias=None):
        doc = {"meta": {"run_id": self.time, "shard": "1/2", "git_head": self.head[:12]},
               "counts": {"total": 1}, "results": [{"script": "sample/test.sh", "status": "failed"}]}
        raw = json.dumps(doc).encode()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr(self.time + "/summary.json", raw)
            z.writestr("latest/summary.json", raw if alias is None else alias)
            z.writestr("unrelated-data.txt", b"not an imported summary")
        return out.getvalue()

    def test_only_one_dated_copy_with_matching_identity_is_accepted(self):
        valid = self.bundle()
        self.assertEqual(2, summary_member(valid, 1, self.head)[2])
        with self.assertRaises(ValueError):
            summary_member(valid, 2, self.head)
        with self.assertRaises(ValueError):
            summary_member(valid, 1, "b" * 40)
        with self.assertRaises(ValueError):
            summary_member(self.bundle(b"{}"), 1, self.head)

    def test_run_digest_and_extracted_summary_are_verified_without_refetching_zip(self):
        raw = self.bundle()
        run = dict(id=5, head_sha=self.head, status="completed", event="schedule", run_attempt=1, conclusion="failure", html_url="https://example.test/run")
        item = {"name": "vulhub-report-shard-1", "id": 7, "workflow_run": {"id": 5, "head_sha": self.head},
                "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
        metadata = [json.dumps(run).encode(), json.dumps({"total_count": 1, "artifacts": [item]}).encode()]
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            history, evidence = project / "history", project / "evidence"
            evidence.mkdir()
            with patch("archive_ci_summaries.fetch", side_effect=[*metadata, raw]):
                collect("test/repo", 5, self.head, history)
            with patch("archive_ci_summaries.fetch", side_effect=metadata):
                collect("test/repo", 5, self.head, history)
            file, = archived_summaries(history)
            with patch.object(Path, "home", return_value=project):
                self.assertEqual([file], runner_summaries(evidence, None))
                self.assertEqual([], runner_summaries(evidence, []))
            local = project / "copy.json"
            local.write_bytes(file.read_bytes())
            cases, errors = case_evidence({"sample/test.sh"}, [local, file], {}, {})
            case = cases[script_id("sample/test.sh")]
            self.assertEqual(0, errors)
            self.assertEqual({"failed": 1}, case["receipts"]["historical"]["counts"])
            self.assertEqual({"run": 5, "commit": self.head, "repository": "test/repo", "shard": "1/2",
                              "status": "failed"}, case["hosted"]["7"])
            file.write_bytes(b"{}")
            with self.assertRaises(ValueError):
                archived_summaries(history)
            with patch("archive_ci_summaries.fetch", side_effect=[metadata[0]]) as fetch:
                with self.assertRaises(ValueError):
                    collect("test/repo", 5, "b" * 40, history)
                self.assertEqual(1, fetch.call_count)
