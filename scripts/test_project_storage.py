import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from project_storage import AREAS, PROJECT, audit, candidate_path, guard_output, project_path


class ProjectStorageTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.mount = Path(temp.name)
        self.root = self.mount / PROJECT
        for rel in AREAS.values():
            (self.root / rel).mkdir(parents=True, exist_ok=True)
        index = self.root / 'operations/storage/legacy-roots.json'
        index.parent.mkdir()
        index.write_text(json.dumps({'old-project-root': 'history'}))

    def test_repeated_key_allocates_one_directory(self):
        def allocate(_):
            path = project_path('history', 'jvm-isolation', mount=self.mount)
            path.mkdir(exist_ok=True)
            return path
        with ThreadPoolExecutor(max_workers=4) as executor:
            self.assertEqual(len(set(executor.map(allocate, range(12)))), 1)
        for bad in ('', '.', '..', '../outside', '/absolute', 'nested/name'):
            with self.assertRaises(ValueError):
                project_path('history', bad, mount=self.mount)

    def test_same_artifact_reuses_its_directory_across_names_and_sessions(self):
        left, right = self.mount / "a.jar", self.mount / "renamed.jar"
        left.write_bytes(b"candidate")
        right.write_bytes(left.read_bytes())
        digest = hashlib.sha256(left.read_bytes()).hexdigest()
        first = candidate_path(left, mount=self.mount)
        self.assertEqual(first.name, "sha256-" + digest)
        self.assertEqual(first, candidate_path(right, mount=self.mount))
        old = first.parent / ("previous-agent-" + digest[:12])
        old.mkdir()
        (old / "ohmyrasp-agent-all.jar").write_bytes(left.read_bytes())
        self.assertEqual(old, candidate_path(right, mount=self.mount))
        first.mkdir()
        with self.assertRaisesRegex(ValueError, "multiple existing"):
            candidate_path(left, mount=self.mount)

    def test_writes_require_right_area_and_actual_mount(self):
        path = self.root / 'history' / 'jvm-isolation'
        guard_output(Path('/var/tmp/results'), 'history', mount=self.mount)
        with self.assertRaisesRegex(ValueError, 'mount unavailable'):
            guard_output(path, 'history', mount=self.mount)
        with patch.object(os.path, 'ismount', return_value=True):
            guard_output(path, 'history', mount=self.mount)
            (self.root / 'history' / 'alias').symlink_to('/var/tmp')
            for wrong in (self.mount / 'new-root', self.root / 'cache', self.root / 'history/alias/escaped'):
                with self.assertRaises(ValueError):
                    guard_output(wrong, 'history', mount=self.mount)

    def test_audit_detects_recreated_names_including_broken_links(self):
        self.assertEqual(audit(self.mount), [])
        (self.mount / 'old-project-root').symlink_to('missing')
        self.assertEqual(len(audit(self.mount)), 1)
        (self.root / 'cache').rmdir()
        self.assertEqual(len(audit(self.mount)), 2)
