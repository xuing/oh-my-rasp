"""Exercise the actual export CLI in temporary new and legacy archive layouts."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from server import DEFAULT_ARCHIVE, HERE


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)

    def export(self, archive, target, *options):
        subprocess.run(
            [
                sys.executable,
                str(HERE / "server.py"),
                "--once",
                "--archive",
                str(archive),
                "--vulhub-reports",
                str(self.home / "no-runner-reports"),
                *map(str, options),
            ],
            check=True,
            capture_output=True,
        )
        html = target.read_text()
        return json.loads(re.search(r'id="seed">(.*?)</script>', html, re.S)[1])

    @staticmethod
    def inventory(identifier):
        return {
            "environments": [
                {
                    "path": "local/report",
                    "java_scope": True,
                    "identifiers": [identifier],
                }
            ]
        }

    def test_project_defaults_and_canonical_candidate_override(self):
        self.assertEqual(
            DEFAULT_ARCHIVE, Path("/mnt/s2510082/Codex/projects/oh-my-rasp/evidence")
        )
        project = self.home / "project"
        evidence = project / "evidence"
        name = Path("candidate-one/checks/application-set.json")
        write(
            evidence / name,
            {
                "candidate_sha256": "1" * 64,
                "applications": {"mybatis-3": {"verdict": "not-run"}},
            },
        )
        write(
            evidence / "candidates" / name,
            {
                "candidate_sha256": "2" * 64,
                "applications": {"openmrs": {"verdict": "not-run"}},
            },
        )
        write(
            project / "dashboard/sources/vulhub-inventory.json",
            self.inventory("CVE-2099-99991"),
        )
        target = project / "dashboard/index.html"
        result = self.export(evidence, target)
        self.assertEqual(
            (result["default"], set(result["builds"]), result["apps"]),
            ("2" * 64, {"2" * 64}, ["openmrs"]),
        )
        self.assertIn("CVE-2099-99991", result["targets"])
        self.assertFalse((evidence / "coverage-dashboard/index.html").exists())

    def test_new_historical_cohort_and_legacy_explicit_output_and_inventory(self):
        project = self.home / "project"
        evidence = project / "evidence"
        write(
            evidence / "candidates/fix-old/corpus-progress.json",
            {"applications": [{"app": "dropwizard"}]},
        )
        self.assertEqual(
            self.export(evidence, project / "dashboard/index.html")["apps"],
            ["dropwizard"],
        )
        legacy = self.home / "old-archive"
        write(
            legacy / "fix-old/corpus-progress.json",
            {"applications": [{"app": "openmrs"}]},
        )
        custom = self.home / "elsewhere/export.html"
        inventory = self.home / "private/inventory.json"
        write(inventory, self.inventory("CVE-2099-99992"))
        result = self.export(
            legacy, custom, "--snapshot", custom, "--historical-inventory", inventory
        )
        self.assertEqual(result["apps"], ["openmrs"])
        self.assertIn("CVE-2099-99992", result["targets"])
        self.assertFalse((legacy / "coverage-dashboard/index.html").exists())
        write(
            legacy / "coverage-dashboard-evidence/vulhub-inventory.json",
            self.inventory("CVE-2099-99993"),
        )
        old_default = self.export(legacy, legacy / "coverage-dashboard/index.html")
        self.assertIn("CVE-2099-99993", old_default["targets"])
