import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from archive_ci_summaries import archived_summaries, collect, summary_member
from coverage_data import case_evidence, runner_summaries, script_id


class ArchiveSummaryTests(unittest.TestCase):
    head = "a" * 40
    time = "20260101T000000Z"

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
