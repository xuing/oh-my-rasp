"""Archived and live caches may hold the same report or different shards of one run."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from coverage_data import case_evidence, runner_summaries, script_id


class RunnerSummaryTest(unittest.TestCase):
    def test_project_and_legacy_sources_share_content_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            project = home / "project"
            archive = project / "evidence"
            archive.mkdir(parents=True)
            migrated = project / "cache/build-and-test/runs"
            legacy = home / ".cache/oh-my-rasp-final/runs"
            separate = home / "explicit/runs"

            def report(root, name, shard, results):
                file = root / name / "summary.json"
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(
                    json.dumps(
                        {
                            "meta": {"run_id": "20261211T031500Z", "shard": shard},
                            "results": [
                                {"script": script, "status": status}
                                for script, status in results
                            ],
                        }
                    )
                )
                return file

            a, b = "sample/java11.sh", "example/java17.sh"
            unique = report(legacy, "first", "1/3", [(a, "passed")])
            duplicate = migrated / "copied" / "summary.json"
            duplicate.parent.mkdir(parents=True)
            duplicate.write_bytes(unique.read_bytes())
            report(migrated, "second", "2/3", [(a, "failed"), (b, "passed")])
            report(migrated, "third", "3/3", [(a, "passed")])
            report(separate, "only", "1/1", [(b, "skipped")])
            with patch.object(Path, "home", return_value=home):
                defaults = runner_summaries(archive, None)
                self.assertEqual(len(defaults), 4)
                cases, invalid = case_evidence({a, b}, defaults, {}, {})
                self.assertEqual(invalid, 0)
                counts = cases[script_id(a)]["receipts"]["historical"]
                self.assertEqual(counts["counts"], {"passed": 2, "failed": 1})
                self.assertEqual(set(counts["last"]), {"passed", "failed"})
                self.assertEqual(len(counts["files"]), 3)
                self.assertEqual(
                    cases[script_id(b)]["receipts"]["historical"]["counts"],
                    {"passed": 1},
                )

                explicit = runner_summaries(archive, [separate])
                self.assertEqual(explicit, [(separate / "only/summary.json").resolve()])
                self.assertEqual(runner_summaries(archive, []), [])
                old = home / "old-archive"
                old.mkdir()
                self.assertEqual(runner_summaries(old, None), [unique.resolve()])
