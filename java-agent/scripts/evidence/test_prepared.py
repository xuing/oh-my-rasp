"""An application that an earlier run got ready is used only when it is the same, whole, and made by this repository."""
import contextlib
import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "acceptance" / "corpus"))
import prepared
import run

APP = {**run.OPTIONAL, "name": "shop", "what": "a shop", "repo": "https://example.org/shop.git", "ref": "0" * 40,
       "image": "maven:3-jdk-17", "java": 17, "prepare": "mvn install", "test": "mvn test"}
HERE, FORK = 1, 2


def artifact(created: str, head: int = HERE, made_in: int = 10, days: float = 30, **more) -> dict:
    until = datetime.now(timezone.utc) + timedelta(days=days)
    return {"id": 1, "created_at": created, "expires_at": until.isoformat(), "expired": False, "size_in_bytes": 1,
            "workflow_run": {"id": made_in, "repository_id": HERE, "head_repository_id": head}, **more}


def tree(root: Path) -> dict:
    """Everything a build tool may look at: contents, links, modes, and times to the nanosecond."""
    return {path.relative_to(root).as_posix(): (path.lstat().st_mode, path.lstat().st_mtime_ns,
                                                path.readlink() if path.is_symlink() else path.read_bytes() if path.is_file() else None)
            for path in sorted(root.rglob("*"))}


class PreparedTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cache = self.root / "cache"
        self.enterContext(patch.object(run, "CACHE", self.cache))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def shop(self) -> list[dict]:
        return [tree(self.cache / place) for place in ("src/shop", "home/shop")]

    def keep_a_shop(self) -> bytes:
        """Packs a small application, and takes it away."""
        for name, text in {"src/shop/.git/HEAD": "ref", "src/shop/mvnw": "#!/bin/sh", "src/shop/target/A.class": "class",
                           "home/shop/.m2/a.jar": "jar", "src/other/kept": "of another application"}.items():
            (self.cache / name).parent.mkdir(parents=True, exist_ok=True)
            (self.cache / name).write_text(text)
        (self.cache / "src/shop/mvnw").chmod(0o775)
        (self.cache / "src/shop/target/latest").symlink_to("A.class")
        self.before = self.shop()
        archive = prepared.pack(APP, self.root / "out")
        self.assertEqual(prepared.name_of(APP), archive.name)
        for place in ("src/shop", "home/shop"):
            shutil.rmtree(self.cache / place)
        return archive.read_bytes()

    def fetch(self, content: bytes, digest_of: bytes) -> bool:
        kept = artifact("2026-01-01", digest="sha256:" + hashlib.sha256(digest_of).hexdigest())
        with patch.object(prepared, "find", return_value=kept), patch.object(prepared, "ask", return_value=io.BytesIO(content)):
            return prepared.fetch(APP)

    def test_the_name_follows_what_decides_the_preparation(self):
        changed = {"repo": "https://example.org/fork.git", "ref": "1" * 40, "image": "maven:3-jdk-21", "java": 21,
                   "prepare": "mvn package", "fresh_prepare": True, "submodules": True, "toolchain": "python",
                   "test_runtime_prepared": True}
        names = {prepared.name_of({**APP, field: value}) for field, value in changed.items()} | {prepared.name_of(APP)}
        self.assertEqual(len(changed) + 1, len(names))
        self.assertEqual(prepared.name_of(APP), prepared.name_of({**APP, "test": "mvn -o test", "timeout_minutes": 5, "min_tests": 1}))

    def test_the_application_comes_back_as_it_was(self):
        content = self.keep_a_shop()
        self.assertTrue(self.fetch(content, digest_of=content))
        self.assertEqual(self.before, self.shop())
        self.assertEqual([6, 2], [len(place) for place in self.before])

    def test_kafka_prepares_the_runtime_of_every_test_task_without_running_tests(self):
        kafka = run.load_apps()["kafka"]
        self.assertTrue(kafka["test_runtime_prepared"])
        for step in kafka["test"]:
            task, = [word for word in step.split() if word.startswith(":") and word.endswith(":test")]
            project = task.removesuffix(":test")
            self.assertIn(project + ":compileTestJava", kafka["prepare"])
            self.assertIn(project + ":prepareTestLibraries", kafka["prepare"])
        with patch.object(prepared.subprocess, "run") as execute, patch.object(prepared, "pack") as pack:
            prepared.build(kafka, self.root)
            execute.assert_called_once()
            self.assertIn("--prepare-only", execute.call_args.args[0])
            self.assertNotIn("--arm", execute.call_args.args[0])
            self.assertTrue(execute.call_args.kwargs["check"])
            pack.assert_called_once_with(kafka, self.root)

    def test_a_first_test_run_still_populates_other_apps_even_if_a_test_fails(self):
        with patch.object(prepared.subprocess, "run") as execute, patch.object(prepared, "pack") as pack:
            execute.side_effect = [subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1)]
            prepared.build(APP, self.root)
            first, second = execute.call_args_list
            self.assertIn("--prepare-only", first.args[0])
            self.assertTrue(first.kwargs["check"])
            self.assertEqual(second.args[0][-6:], ["--skip-prepare", "--arm", "baseline", "--chosen", "--limit", "600"])
            self.assertFalse(second.kwargs["check"])
            pack.assert_called_once_with(APP, self.root)

    def test_prepare_failure_never_publishes_an_incomplete_cache(self):
        with patch.object(prepared.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "prepare")), \
                patch.object(prepared, "pack") as pack:
            with self.assertRaises(subprocess.CalledProcessError):
                prepared.build(APP, self.root)
            pack.assert_not_called()

    def test_nothing_is_left_of_a_damaged_archive(self):
        content = self.keep_a_shop()
        for damaged, digest_of in ((content[:len(content) // 2], content), (b"no archive", b"no archive"), (content, b"something else")):
            self.assertFalse(self.fetch(damaged, digest_of))
            self.assertEqual(["home", "src", "src/other", "src/other/kept"], sorted(tree(self.cache)))

    def test_a_checkout_that_is_there_already_stays(self):
        content = self.keep_a_shop()
        mine = self.cache / "src/shop/Mine.java"
        mine.parent.mkdir()
        mine.write_text("not committed yet")
        self.assertFalse(self.fetch(content, digest_of=content))
        self.assertEqual("not committed yet", mine.read_text())

    def test_only_what_this_repository_made_counts(self):
        mine, older = artifact("2026-01-02"), artifact("2026-01-01")
        useless = [artifact("2026-01-03", head=FORK), artifact("2026-01-04", head=None), artifact("2026-01-05", expired=True),
                   artifact("2026-01-06", workflow_run=None)]
        self.assertIs(mine, prepared.newest([older, *useless, mine]))
        self.assertIsNone(prepared.newest(useless))
        with patch.object(prepared, "THIS_RUN", 77):
            of_this_run = artifact("2026-01-07", head=FORK, made_in=77)
            self.assertIs(of_this_run, prepared.newest([mine, of_this_run]))

    def test_an_archive_is_missing_before_it_is_gone(self):
        kept = {prepared.name_of(APP): [artifact("2026-01-01", days=5)]}
        other = {**APP, "name": "other"}
        with patch.object(prepared, "ask", side_effect=lambda path: io.BytesIO(
                prepared.json.dumps({"artifacts": next((found for name, found in kept.items() if name in path), [])}).encode())):
            self.assertEqual(["other"], prepared.missing([APP, other], days=0))
            self.assertEqual(["shop", "other"], prepared.missing([APP, other], days=14))

    def test_a_run_goes_on_when_github_does_not_answer(self):
        with patch.object(prepared, "ask", side_effect=urllib.error.URLError("no network")):
            self.assertEqual([], prepared.missing([APP], days=0))
            self.assertFalse(prepared.fetch(APP))


if __name__ == "__main__":
    unittest.main()
