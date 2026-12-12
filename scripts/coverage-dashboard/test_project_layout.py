"""Exercise the actual export CLI in temporary new and legacy archive layouts."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from server import DEFAULT_ARCHIVE, HERE, project_storage, publish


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

    def test_installer_help_and_invalid_arguments_leave_the_existing_unit_alone(self):
        directory = self.home / "systemd/user"
        directory.mkdir(parents=True)
        unit = directory / "ohmyrasp-coverage-dashboard.service"
        unit.write_text("existing service")
        # PATH contains no systemctl. Resolving it for a help or error path is itself a failure.
        env = {**os.environ, "XDG_CONFIG_HOME": str(self.home), "PATH": str(self.home)}
        for args, expected in [(["--help"], 0), (["--cohort-timer", "--help"], 0),
                               (["--not-an-option"], 2), (["--port", "-1"], 2)]:
            with self.subTest(args=args):
                status = subprocess.run([sys.executable, str(HERE / "install-service.py"), *args],
                                        env=env, text=True, capture_output=True)
                self.assertEqual(status.returncode, expected, status.stderr)
                self.assertIn("usage:", status.stdout + status.stderr)
                self.assertEqual(list(directory.iterdir()), [unit])
                self.assertEqual(unit.read_text(), "existing service")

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
        self.assertEqual(DEFAULT_ARCHIVE, project_storage.project_path("evidence"))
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

    def test_legacy_default_survives_alternating_ledgers_and_exports_only_its_cohort(self):
        archive = self.home / "project/evidence"
        target = archive.parent / "dashboard/index.html"
        current, old = "b" * 64, "a" * 64
        ledgers = {}
        for sha, app in [(current, "flink"), (old, "calcite")]:
            ledger = archive / "candidates" / sha / "checks/application-set.json"
            data = {
                "candidate_sha256": sha,
                "applications": {app: {"verdict": "not-run"}},
            }
            write(ledger, data)
            ledgers[sha] = ledger, data
        for changed in (old, current, old):
            write(*ledgers[changed])
            x = self.export(archive, target, "--default-candidate", current)
            self.assertEqual(x["default"], current)
            self.assertEqual(x["cohorts"], {current: ["flink"]})
            self.assertEqual(set(x["builds"]), {current})
            self.assertTrue(ledgers[old][0].exists())
            self.assertEqual(x["apps"], ["flink"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.export(archive, target, "--default-candidate", "f" * 64)

    def test_shared_mount_guard_runs_before_creating_or_replacing_a_snapshot(self):
        # Exercise the real guard against a temporary directory representing the shared mount.
        mount = self.home / "nas"
        mount.mkdir()
        target = project_storage.project_path("dashboard", mount=mount) / "index.html"
        misplaced = (
            project_storage.project_path("evidence", mount=mount)
            / "unwanted/index.html"
        )
        outside = self.home / "independent/export.html"
        guard = project_storage.guard_output
        with patch.object(
            project_storage,
            "guard_output",
            side_effect=lambda path, area: guard(path, area, mount=mount),
        ):
            with patch.object(project_storage.os.path, "ismount", return_value=True):
                publish(target, b"first")
                with self.assertRaises(ValueError):
                    publish(misplaced, b"unexpected")
                self.assertFalse(misplaced.parent.exists())
            with patch.object(project_storage.os.path, "ismount", return_value=False):
                with self.assertRaises(ValueError):
                    publish(target, b"unexpected")
                self.assertEqual(target.read_bytes(), b"first")
                publish(outside, b"independent")
                self.assertEqual(outside.read_bytes(), b"independent")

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
